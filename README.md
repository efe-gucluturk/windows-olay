# windows-olay

Windows **Güvenlik olay günlüğü** XML dışa aktarımını inceler. Sadece dosya okur; çevrimdışı, sadece
standart kütüphane.

Dışa aktarma (yönetici PowerShell, kendi makinende):

```
wevtutil qe Security /f:xml /c:5000 > guvenlik.xml
python winolay.py guvenlik.xml
python winolay.py guvenlik.xml --esik 10
```

## Tespitler

| Olay | Anlamı |
|---|---|
| 4625 yığını | Aynı kaynaktan çok başarısız giriş (4+ farklı hesapsa parola püskürtme) |
| 4624 tip 3/10 | Uzaktan ağ/RDP girişi (yerel girişler işaretlenmez) |
| 4720 | Yeni kullanıcı hesabı |
| 4732/4728/4756 | Yönetici grubuna ekleme |
| 1102 / 104 | Denetim/olay günlüğü silindi (iz örtme) |
| 4688 | Şüpheli süreç (mimikatz, psexec, certutil, mshta...) |
| 4697 / 7045 | Yeni servis kuruldu |

Çıkış kodu: `0` yüksek bulgu yok, `1` yüksek bulgu var, `2` hata.

## Güvenlik notları

- `DOCTYPE`/`ENTITY` içeren XML reddedilir (XML bombası / XXE).
- Çıktıdaki kontrol karakterleri temizlenir; dosya boyutu sınırlıdır.
- Örnek veri uydurmadır (belgeleme IP'leri). 4688 için komut satırı denetimi açık olmalıdır.

## Sınırlar

Sadece Güvenlik günlüğü olayları ve yukarıdaki kimlikler. `.evtx` dosyasını doğrudan okumaz.
Bulgular ipucudur; bağlama göre doğrula.

## Test

```
python -m unittest discover -s tests
```
