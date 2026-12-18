#!/usr/bin/env python3
"""winolay - Windows Güvenlik olay günlüğü XML dışa aktarımını inceler (sadece okur, çevrimdışı).

Dışa aktarma (yönetici PowerShell):
  wevtutil qe Security /f:xml /c:5000 > guvenlik.xml
Tespitler: 4625 başarısız giriş yığını, 4624 uzaktan (tip 3/10) girişler, 4720 yeni hesap,
4732/4728 yönetici gruplarına ekleme, 1102/104 günlük silme, 4688 şüpheli süreç, 4697/7045 yeni servis.
XML'de DOCTYPE/ENTITY reddedilir (XML bombası / XXE). Sadece standart kütüphane.
"""
from __future__ import annotations

import argparse
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path

MAX_BYTES = 200 * 1024 * 1024
CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
SUSPICIOUS_PROC = re.compile(r"\\(mimikatz|procdump|psexec|nc|ncat|wce|pwdump)[^\\]*\.exe$", re.I)
LOLBIN_PROC = re.compile(r"\\(certutil|bitsadmin|mshta|regsvr32|rundll32)\.exe$", re.I)
XML_DECL = re.compile(r"<\?xml[^>]*\?>")
ADMIN_GROUPS = re.compile(r"administrators|yöneticiler|domain admins", re.I)


def clean(s: object, n: int = 100) -> str:
    return CTRL.sub("?", str(s))[:n]


def parse_events(data: bytes) -> list[dict]:
    head = data[:4096].lower()
    if b"<!doctype" in head or b"<!entity" in data[:200000].lower():
        raise ValueError("DOCTYPE/ENTITY içeren XML reddedildi")
    text = data.decode("utf-8", errors="replace")
    if "<Events" not in text[:500]:
        # wevtutil çıktısı kök öğesiz Event listesidir: XML bildirimini at, tek kök altına sar
        text = "<Events>" + XML_DECL.sub("", text) + "</Events>"
    root = ET.fromstring(text)
    out = []
    for ev in root.iter("{%s}Event" % NS["e"]):
        sysn = ev.find("e:System", NS)
        if sysn is None:
            continue
        eid = (sysn.findtext("e:EventID", default="", namespaces=NS) or "").strip()
        tc = sysn.find("e:TimeCreated", NS)
        data_map = {d.get("Name"): (d.text or "") for d in ev.findall("e:EventData/e:Data", NS) if d.get("Name")}
        out.append({"id": eid, "time": tc.get("SystemTime", "") if tc is not None else "",
                    "computer": sysn.findtext("e:Computer", default="", namespaces=NS), "data": data_map})
    return out


def analyze(events: list[dict], fail_threshold: int = 5) -> list[tuple[str, str]]:
    findings: list[tuple[str, str]] = []
    fails: dict[str, int] = Counter()
    fail_users: dict[str, set] = defaultdict(set)
    for e in events:
        d, eid = e["data"], e["id"]
        if eid == "4625":
            src = d.get("IpAddress", "-") or "-"
            fails[src] += 1
            fail_users[src].add(d.get("TargetUserName", "?"))
        elif eid == "4624" and d.get("LogonType") in {"3", "10"} and d.get("IpAddress") not in {"-", "", "::1", "127.0.0.1", None}:
            kind = "RDP" if d["LogonType"] == "10" else "ağ"
            findings.append(("ORTA", f"{e['time'][:19]} uzaktan ({kind}) giriş: {clean(d.get('TargetUserName'))} <- {clean(d.get('IpAddress'))}"))
        elif eid == "4720":
            findings.append(("ORTA", f"{e['time'][:19]} yeni hesap oluşturuldu: {clean(d.get('TargetUserName'))} (yapan: {clean(d.get('SubjectUserName'))})"))
        elif eid in {"4732", "4728", "4756"} and ADMIN_GROUPS.search(d.get("TargetUserName", "")):
            findings.append(("YÜKSEK", f"{e['time'][:19]} yönetici grubuna ekleme: {clean(d.get('MemberName') or d.get('MemberSid'))} -> {clean(d.get('TargetUserName'))}"))
        elif eid in {"1102", "104"}:
            findings.append(("YÜKSEK", f"{e['time'][:19]} denetim/olay günlüğü SİLİNDİ (iz örtme belirtisi)"))
        elif eid == "4688" and SUSPICIOUS_PROC.search(d.get("NewProcessName", "")):
            findings.append(("YÜKSEK", f"{e['time'][:19]} şüpheli süreç: {clean(d.get('NewProcessName'))} (yapan: {clean(d.get('SubjectUserName'))})"))
        elif eid == "4688" and LOLBIN_PROC.search(d.get("NewProcessName", "")):
            findings.append(("ORTA", f"{e['time'][:19]} LOLBin çalıştı (meşru olabilir, komut satırını incele): {clean(d.get('NewProcessName'))} (yapan: {clean(d.get('SubjectUserName'))})"))
        elif eid in {"4697", "7045"}:
            findings.append(("ORTA", f"{e['time'][:19]} yeni servis kuruldu: {clean(d.get('ServiceName'))} -> {clean(d.get('ServiceFileName') or d.get('ImagePath'))}"))
    for src, n in fails.most_common():
        if n >= fail_threshold:
            users = len(fail_users[src])
            tag = "parola püskürtme olabilir" if users >= 4 else "kaba kuvvet olabilir"
            findings.append(("YÜKSEK", f"{n} başarısız giriş (4625) kaynak {clean(src)}, {users} farklı hesap: {tag}"))
    order = {"YÜKSEK": 0, "ORTA": 1}
    return sorted(findings, key=lambda f: order[f[0]])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Windows Güvenlik olay XML'ini inceler")
    ap.add_argument("xml", type=Path)
    ap.add_argument("--esik", type=int, default=5)
    args = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try:
        if args.xml.stat().st_size > MAX_BYTES:
            raise ValueError("dosya çok büyük")
        events = parse_events(args.xml.read_bytes())
    except (OSError, ET.ParseError) as exc:
        print("Hata: XML okunamadı veya bozuk.", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"Hata: {clean(exc)}", file=sys.stderr)
        return 2
    findings = analyze(events, args.esik)
    print(f"{len(events)} olay okundu.")
    for lvl, msg in findings:
        print(f"[{lvl}] {msg}")
    if not findings:
        print("Dikkat çeken bir bulgu yok.")
    return 1 if any(l == "YÜKSEK" for l, _ in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
