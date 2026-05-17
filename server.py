"""Hale WAF — Python 3 HTTP sunucusu (stdlib only, no pip required)"""

import json
import re
import time
import threading
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs, unquote_plus
from pathlib import Path
from typing import Optional

PORT = 3000
PUBLIC = Path(__file__).parent / "public"

# ── SSE client registry ───────────────────────────────────────────────────────
log_clients: list = []
log_lock = threading.Lock()


def push_log(entry: dict):
    data = "data: " + json.dumps(entry, ensure_ascii=False) + "\n\n"
    encoded = data.encode()
    with log_lock:
        dead = []
        for wfile in log_clients:
            try:
                wfile.write(encoded)
                wfile.flush()
            except Exception:
                dead.append(wfile)
        for d in dead:
            log_clients.remove(d)


# ── WAF rules ─────────────────────────────────────────────────────────────────
WAF_RULES = [
    {
        "id": "XSS",
        "label": "Cross-Site Scripting (XSS)",
        "color": "#f97316",
        "pattern": re.compile(
            r"(<script[\s\S]*?>[\s\S]*?</script>|javascript\s*:|on\w+\s*=|"
            r"<iframe|<img[^>]+onerror|<svg[^>]+onload|alert\s*\(|"
            r"document\.cookie|document\.write|eval\s*\()",
            re.IGNORECASE,
        ),
        "description": "Tarayıcıda zararlı script çalıştırmaya yönelik payload tespit edildi.",
    },
    {
        "id": "SQL_INJECTION",
        "label": "SQL Injection",
        "color": "#ef4444",
        "pattern": re.compile(
            r"(--|;.*--|/\*|\*/|xp_|UNION\s+SELECT|SELECT\s+\S+\s+FROM|INSERT\s+INTO|"
            r"DROP\s+TABLE|DELETE\s+FROM|UPDATE\s+\S+\s+SET|OR\s+1\s*=\s*1|"
            r"AND\s+1\s*=\s*1|EXEC\s*\(|EXECUTE\s*\(|'\s*(OR|AND)\s+')",
            re.IGNORECASE,
        ),
        "description": "SQL sorgusunu manipüle etmeye çalışan payload tespit edildi.",
    },
    {
        "id": "PATH_TRAVERSAL",
        "label": "Path Traversal",
        "color": "#8b5cf6",
        "pattern": re.compile(
            r"(\.\./|\.\.\\|%2e%2e%2f|%252e%252e|/etc/passwd|/etc/shadow|"
            r"/windows/system32)",
            re.IGNORECASE,
        ),
        "description": "Sunucu dosya sistemine yetkisiz erişim girişimi tespit edildi.",
    },
    {
        "id": "CMD_INJECTION",
        "label": "Command Injection",
        "color": "#ec4899",
        "pattern": re.compile(
            r"(\||;|`|\$\(|&&|\|\||nc\s|wget\s|curl\s.*http|/bin/sh|/bin/bash|"
            r"cmd\.exe|powershell)",
            re.IGNORECASE,
        ),
        "description": "Sunucuda komut çalıştırmaya yönelik payload tespit edildi.",
    },
]

# ── Rate limiter ──────────────────────────────────────────────────────────────
rate_map: dict = {}
RATE_LIMIT = 10
RATE_WINDOW = 5  # seconds


def check_rate(ip: str) -> bool:
    now = time.time()
    entry = rate_map.get(ip, {"count": 0, "start": now})
    if now - entry["start"] > RATE_WINDOW:
        entry = {"count": 1, "start": now}
    else:
        entry["count"] += 1
    rate_map[ip] = entry
    return entry["count"] > RATE_LIMIT


# ── MIME types ────────────────────────────────────────────────────────────────
MIME = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css",
    ".js": "application/javascript",
    ".ico": "image/x-icon",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass  # silence default access log

    # ── helpers ──────────────────────────────────────────────────────────────
    def _send_json(self, code: int, obj: dict):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def _client_ip(self) -> str:
        return self.client_address[0]

    def _parse_url(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        return parsed.path, {k: v[0] for k, v in qs.items()}

    def _read_body(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        if length == 0:
            return {}
        raw = self.rfile.read(length).decode()
        ct = self.headers.get("Content-Type", "")
        if "json" in ct:
            try:
                return json.loads(raw)
            except Exception:
                return {}
        # form-urlencoded
        return {k: v[0] for k, v in parse_qs(raw).items()}

    # ── Simulated attack damage (WAF off) ────────────────────────────────────
    DAMAGE_TEMPLATES = {
        "SQL_INJECTION": {
            "title": "Veritabanı Sızdırıldı!",
            "description": "Saldırgan tüm kullanıcı tablosunu dump etti.",
            "data": [
                {"id": 1, "username": "admin",    "password": "5f4dcc3b5aa765d61d8327deb882cf99", "email": "admin@site.com", "role": "ADMIN"},
                {"id": 2, "username": "mehmet",   "password": "e10adc3949ba59abbe56e057f20f883e", "email": "mehmet@site.com", "role": "user"},
                {"id": 3, "username": "ayse",     "password": "25f9e794323b453885f5181f1b624d0b", "email": "ayse@site.com",   "role": "user"},
                {"id": 4, "username": "superuser","password": "d8578edf8458ce06fbc5bb76a58c5ca4","email": "su@site.com",      "role": "SUPERADMIN"},
            ],
        },
        "XSS": {
            "title": "Cookie/Session Çalındı!",
            "description": "Zararlı script kurban tarayıcısında çalıştı ve oturum bilgileri saldırgana iletildi.",
            "data": {
                "stolen_cookies": "session_id=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYWRtaW4ifQ",
                "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
                "victim_ip": "192.168.1.42",
                "exfil_url": "http://attacker.com/steal?c=<cookie>",
            },
        },
        "PATH_TRAVERSAL": {
            "title": "Sistem Dosyası Okundu!",
            "description": "Saldırgan sunucunun /etc/passwd dosyasını okudu — tüm sistem kullanıcıları açığa çıktı.",
            "data": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nmysql:x:27:27:MySQL Server:/var/lib/mysql:/bin/false\napp_user:x:1001:1001::/home/app_user:/bin/bash",
        },
        "CMD_INJECTION": {
            "title": "Uzaktan Komut Çalıştırıldı!",
            "description": "Saldırgan sunucuda root yetkisiyle sistem komutları çalıştırdı.",
            "data": "uid=0(root) gid=0(root) groups=0(root)\n\nLinux prod-server 5.15.0-91-generic #101-Ubuntu\n\n/var/www/html:\ntotal 48\ndrwxr-xr-x  8 root root 4096 May 15 09:23 .\n-rw-r--r--  1 root root  892 May 15 09:01 .env\n-rw-r--r--  1 root root 1234 May 15 08:44 config.php\n\nDB_HOST=localhost\nDB_USER=root\nDB_PASS=Sup3rS3cr3tP@ss!\nSECRET_KEY=sk-prod-xK9mN2pL8qR5vT3w",
        },
        "DDOS_RATE_LIMIT": {
            "title": "Sunucu Çöktü!",
            "description": "Aşırı istek yükü altında sunucu yanıt veremez hale geldi. Tüm gerçek kullanıcılar hizmet dışında kaldı.",
            "data": {
                "requests_per_second": 8420,
                "avg_response_time_ms": 18743,
                "error_rate": "94%",
                "status": "503 Service Unavailable",
                "affected_users": "~12,400 aktif kullanıcı",
            },
        },
    }

    # ── WAF check ─────────────────────────────────────────────────────────────
    def _waf_check(self, query: dict, body: dict, waf_on: bool) -> Optional[dict]:
        ip = self._client_ip()

        # Rate limit (her zaman kontrol et — WAF kapalıyken de tespit et ama logla)
        rate_exceeded = check_rate(ip)

        # Payload tarama
        matched_rule = None
        matched_val = None
        targets = list(query.values()) + list(body.values())
        for raw in targets:
            val = unquote_plus(str(raw))
            for rule in WAF_RULES:
                if rule["pattern"].search(val):
                    matched_rule = rule
                    matched_val = val
                    break
            if matched_rule:
                break

        if rate_exceeded:
            damage = self.DAMAGE_TEMPLATES["DDOS_RATE_LIMIT"]
            entry = {
                "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "type": "DDOS_RATE_LIMIT",
                "label": "DDoS / Rate Limiting",
                "color": "#06b6d4",
                "ip": ip,
                "payload": "(çok fazla istek)",
                "blocked": waf_on,
                "waf_on": waf_on,
            }
            if waf_on:
                entry["description"] = f"{RATE_WINDOW} saniyede {RATE_LIMIT} istek limitini aştı. IP geçici olarak engellendi."
            else:
                entry["description"] = f"WAF KAPALI — Rate limit aşıldı ama engellenmedi! Sunucu çöküyor."
                entry["damage"] = damage
            push_log(entry)
            return entry

        if matched_rule:
            damage = self.DAMAGE_TEMPLATES.get(matched_rule["id"])
            entry = {
                "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "type": matched_rule["id"],
                "label": matched_rule["label"],
                "color": matched_rule["color"],
                "ip": ip,
                "payload": (matched_val or "")[:200],
                "blocked": waf_on,
                "waf_on": waf_on,
            }
            if waf_on:
                entry["description"] = matched_rule["description"]
            else:
                entry["description"] = f"WAF KAPALI — Saldırı tespit edildi ama engellenemedi!"
                if damage:
                    entry["damage"] = damage
            push_log(entry)
            return entry

        # Temiz istek
        push_log({
            "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "type": "ALLOWED",
            "label": "İzin Verildi",
            "color": "#22c55e",
            "ip": ip,
            "payload": json.dumps({"query": query, "body": body})[:200],
            "description": "Hiçbir tehdit tespit edilmedi. İstek sunucuya iletildi.",
            "blocked": False,
            "waf_on": waf_on,
        })
        return None

    # ── GET ───────────────────────────────────────────────────────────────────
    def do_GET(self):
        path, query = self._parse_url()

        # SSE stream
        if path == "/logs/stream":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            with log_lock:
                log_clients.append(self.wfile)
            # Keep connection alive
            try:
                while True:
                    time.sleep(15)
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
            except Exception:
                pass
            return

        # API endpoints
        if path.startswith("/api/"):
            waf_on = query.get("waf") == "on"
            hit = self._waf_check(query, {}, waf_on)
            if hit and waf_on:
                self._send_json(429 if hit["type"] == "DDOS_RATE_LIMIT" else 403,
                                {"blocked": True, "rule": hit})
            elif hit and not waf_on:
                # WAF kapalı — saldırı geçti, hasar simüle et
                self._send_json(200, {"success": False, "attacked": True, "rule": hit, "damage": hit.get("damage")})
            elif path == "/api/search":
                self._send_json(200, {"success": True, "message": f"Arama: {query.get('q', '')}"})
            elif path == "/api/file":
                self._send_json(200, {"success": True, "message": f"Dosya: {query.get('path', '')}"})
            else:
                self._send_json(404, {"error": "not found"})
            return

        # Static files
        if path == "/" or path == "":
            path = "/index.html"
        file_path = PUBLIC / path.lstrip("/")
        if file_path.is_file():
            ext = file_path.suffix
            mime = MIME.get(ext, "application/octet-stream")
            content = file_path.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
        else:
            self.send_response(404)
            self.end_headers()

    # ── POST ──────────────────────────────────────────────────────────────────
    def do_POST(self):
        path, query = self._parse_url()
        body = self._read_body()

        if path.startswith("/api/"):
            waf_on = query.get("waf") == "on"
            hit = self._waf_check(query, body, waf_on)
            if hit and waf_on:
                self._send_json(429 if hit["type"] == "DDOS_RATE_LIMIT" else 403,
                                {"blocked": True, "rule": hit})
            elif hit and not waf_on:
                self._send_json(200, {"success": False, "attacked": True, "rule": hit, "damage": hit.get("damage")})
            elif path == "/api/login":
                self._send_json(200, {"success": True, "message": "Giriş isteği alındı (demo)."})
            elif path == "/api/run":
                self._send_json(200, {"success": True, "message": f"Komut: {body.get('cmd', '')}"})
            else:
                self._send_json(404, {"error": "not found"})
        else:
            self.send_response(404)
            self.end_headers()

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"Hale WAF çalışıyor → http://localhost:{PORT}")
    print("Durdurmak için Ctrl+C")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nSunucu kapatıldı.")
