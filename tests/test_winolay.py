import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import winolay as w  # noqa: E402

S = Path(__file__).resolve().parent.parent / "samples" / "guvenlik.xml"


class Tests(unittest.TestCase):
    def setUp(self):
        self.events = w.parse_events(S.read_bytes())
        self.f = w.analyze(self.events)
        self.text = "\n".join(m for _, m in self.f)

    def test_parse_count(self):
        self.assertEqual(len(self.events), 13)

    def test_spray_flagged(self):
        self.assertIn("6 başarısız giriş", self.text)
        self.assertIn("parola püskürtme", self.text)

    def test_other_detections(self):
        for want in ("uzaktan (RDP)", "yeni hesap oluşturuldu", "yönetici grubuna ekleme", "mimikatz", "yeni servis", "SİLİNDİ"):
            self.assertIn(want, self.text)

    def test_local_logon_not_flagged(self):
        self.assertNotIn("ali <-", self.text)

    def test_threshold(self):
        self.assertFalse(any("başarısız giriş" in m for _, m in w.analyze(self.events, fail_threshold=10)))

    def test_high_first(self):
        self.assertEqual(self.f[0][0], "YÜKSEK")

    def test_doctype_rejected(self):
        bomb = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><Events>&a;</Events>'
        with self.assertRaises(ValueError):
            w.parse_events(bomb)

    def test_lolbin_is_medium_not_high(self):
        ev = [{"id": "4688", "time": "2026-12-18T09:00:00", "computer": "PC",
               "data": {"NewProcessName": "C:\\Windows\\System32\\rundll32.exe", "SubjectUserName": "ali"}}]
        f = w.analyze(ev)
        self.assertEqual([l for l, _ in f], ["ORTA"])

    def test_cli(self):
        self.assertEqual(w.main([str(S)]), 1)
        self.assertEqual(w.main([str(S.parent / "yok.xml")]), 2)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "b.xml"
            p.write_text("<bozuk", encoding="utf-8")
            self.assertEqual(w.main([str(p)]), 2)


if __name__ == "__main__":
    unittest.main()
