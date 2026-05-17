# Hale WAF — Engelleme Mekanizmaları

## Genel Mimari

Hale WAF, host-based bir uygulama katmanı (Layer 7) WAF'ıdır. Her HTTP isteği sunucuya ulaşmadan önce WAF middleware'inden geçer. Middleware, isteğin URL parametrelerini ve body'sini tarar; tehdit tespit ederse isteği bloklar ve sunucuya iletmez.

```
İstemci → WAF Middleware → (temiz ise) Web Sunucusu
                ↓
          (tehdit varsa)
          403 / 429 döner
```

---

## 1. SQL Injection

**Tehdit:** Saldırgan, arama kutusu veya form alanlarına SQL sözdizimi girerek veritabanı sorgusunu manipüle etmeye çalışır. Başarılı olursa tüm kullanıcı tablosunu okuyabilir, silebilir ya da admin girişini bypass edebilir.

**Engelleme yöntemi:** Regex ile aşağıdaki pattern'ler aranır:

```
-- (SQL yorum satırı)
UNION SELECT
SELECT ... FROM
DROP TABLE
DELETE FROM
OR 1=1
EXEC() / EXECUTE()
```

Eşleşme bulunursa istek **403 Forbidden** ile reddedilir, payload loglanır.

---

## 2. Cross-Site Scripting (XSS)

**Tehdit:** Saldırgan, sayfaya JavaScript kodu enjekte eder. Bu kod kurbanın tarayıcısında çalışarak oturum cookie'lerini çalar veya sayfa içeriğini değiştirir.

**Engelleme yöntemi:** Aşağıdaki pattern'ler kontrol edilir:

```
<script>...</script>
javascript: (protokol)
onerror= / onload= (HTML olay işleyicileri)
<iframe>
alert() / document.cookie / eval()
```

SQL Injection kontrolünden önce çalışır çünkü XSS payload'ları da tırnak (`'`) içerebilir ve yanlış kural tetiklenebilir.

---

## 3. DDoS / Rate Limiting

**Tehdit:** Saldırgan çok sayıda istek göndererek sunucu kaynaklarını tüketir; gerçek kullanıcılar hizmet alamaz hale gelir.

**Engelleme yöntemi:** Her IP için kayan pencere (sliding window) algoritması:

```
Pencere: 5 saniye
Limit:   10 istek

Aşılırsa → 429 Too Many Requests
           IP geçici olarak engellenir
```

Bu kontrol diğer tüm kurallardan önce çalışır. WAF kapalı olsa bile rate limit aşımı loglanır.

---

## 4. Path Traversal

**Tehdit:** Saldırgan dosya yolu parametresine `../` dizileri ekleyerek web dizininin dışına çıkar ve `/etc/passwd`, `/etc/shadow` gibi sistem dosyalarını okumaya çalışır.

**Engelleme yöntemi:** Aşağıdaki pattern'ler aranır:

```
../  veya ..\  (dizin atlama)
%2e%2e%2f      (URL encoded)
/etc/passwd
/etc/shadow
/windows/system32
```

---

## 5. Command Injection

**Tehdit:** Saldırgan, uygulama bir sistem komutu çalıştırıyorsa buna ek komutlar enjekte eder. Başarılı olursa sunucuda root yetkisiyle komut çalıştırabilir, reverse shell açabilir.

**Engelleme yöntemi:** Shell operatörü ve tehlikeli komut pattern'leri taranır:

```
|  ;  `  &&  ||   (komut zincirleme operatörleri)
$()              (subshell)
nc / wget / curl (ağ araçları)
/bin/sh / /bin/bash
cmd.exe / powershell
```

---

## Tespit Yöntemi: Signature-Based

Hale WAF, **imza tabanlı (signature-based)** tespit kullanır. Her kural önceden tanımlanmış bir regex pattern'idir. Avantajı hız ve öngörülebilirliktir; dezavantajı ise bilinmeyen veya encode edilmiş saldırı varyantlarını kaçırabilmesidir.

Gerçek dünya WAF'ları buna ek olarak anomali tabanlı veya makine öğrenmesi destekli yöntemler de kullanır.

---

## HTTP Durum Kodları

| Kod | Anlam | Ne zaman döner |
|-----|-------|----------------|
| 200 | OK | Temiz istek, sunucuya iletildi |
| 403 | Forbidden | Saldırı pattern'i tespit edildi |
| 429 | Too Many Requests | Rate limit aşıldı |
