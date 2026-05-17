const express = require('express');
const cors = require('cors');
const path = require('path');

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

// ── SSE log stream ────────────────────────────────────────────────────────────
const logClients = [];
function pushLog(entry) {
  const data = JSON.stringify(entry);
  logClients.forEach(res => res.write(`data: ${data}\n\n`));
}

app.get('/logs/stream', (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();
  logClients.push(res);
  req.on('close', () => {
    const i = logClients.indexOf(res);
    if (i !== -1) logClients.splice(i, 1);
  });
});

// ── WAF patterns ──────────────────────────────────────────────────────────────
const WAF_RULES = [
  {
    id: 'SQL_INJECTION',
    label: 'SQL Injection',
    color: '#ef4444',
    pattern: /('|--|;|\/\*|\*\/|xp_|UNION\s+SELECT|SELECT\s+.*FROM|INSERT\s+INTO|DROP\s+TABLE|DELETE\s+FROM|UPDATE\s+.*SET|OR\s+1\s*=\s*1|AND\s+1\s*=\s*1|EXEC\s*\(|EXECUTE\s*\()/i,
    description: 'SQL sorgusunu manipüle etmeye çalışan payload tespit edildi.',
  },
  {
    id: 'XSS',
    label: 'Cross-Site Scripting (XSS)',
    color: '#f97316',
    pattern: /(<script[\s\S]*?>[\s\S]*?<\/script>|javascript\s*:|on\w+\s*=|<iframe|<img[^>]+onerror|<svg[^>]+onload|alert\s*\(|document\.cookie|document\.write|eval\s*\()/i,
    description: 'Tarayıcıda zararlı script çalıştırmaya yönelik payload tespit edildi.',
  },
  {
    id: 'PATH_TRAVERSAL',
    label: 'Path Traversal',
    color: '#8b5cf6',
    pattern: /(\.\.\/|\.\.\\|%2e%2e%2f|%252e%252e|\/etc\/passwd|\/etc\/shadow|\/windows\/system32)/i,
    description: 'Sunucu dosya sistemine yetkisiz erişim girişimi tespit edildi.',
  },
  {
    id: 'CMD_INJECTION',
    label: 'Command Injection',
    color: '#ec4899',
    pattern: /(\||;|`|\$\(|&&|\|\||nc\s|wget\s|curl\s.*http|\/bin\/sh|\/bin\/bash|cmd\.exe|powershell)/i,
    description: 'Sunucuda komut çalıştırmaya yönelik payload tespit edildi.',
  },
];

// ── Rate limiter (DDoS) ───────────────────────────────────────────────────────
const rateLimitMap = new Map();
const RATE_LIMIT = 10;     // max istek
const RATE_WINDOW = 5000;  // 5 saniye

function checkRateLimit(ip) {
  const now = Date.now();
  const entry = rateLimitMap.get(ip) || { count: 0, start: now };
  if (now - entry.start > RATE_WINDOW) {
    entry.count = 1;
    entry.start = now;
  } else {
    entry.count += 1;
  }
  rateLimitMap.set(ip, entry);
  return entry.count > RATE_LIMIT;
}

// ── WAF middleware ────────────────────────────────────────────────────────────
function wafMiddleware(req, res, next) {
  if (!req.query.waf || req.query.waf !== 'on') return next();

  const ip = req.ip || '127.0.0.1';

  // DDoS / Rate limit
  if (checkRateLimit(ip)) {
    const entry = {
      time: new Date().toISOString(),
      type: 'DDOS_RATE_LIMIT',
      label: 'DDoS / Rate Limiting',
      color: '#06b6d4',
      ip,
      payload: '(çok fazla istek)',
      description: `${RATE_WINDOW / 1000} saniyede ${RATE_LIMIT} istek limitini aştı. IP geçici olarak engellendi.`,
      blocked: true,
    };
    pushLog(entry);
    return res.status(429).json({ blocked: true, rule: entry });
  }

  // Payload tarama — query params + body
  const targets = [
    ...Object.values(req.query),
    ...Object.values(req.body || {}),
  ].map(v => String(v));

  for (const target of targets) {
    for (const rule of WAF_RULES) {
      if (rule.pattern.test(target)) {
        const entry = {
          time: new Date().toISOString(),
          type: rule.id,
          label: rule.label,
          color: rule.color,
          ip,
          payload: target.slice(0, 200),
          description: rule.description,
          blocked: true,
        };
        pushLog(entry);
        return res.status(403).json({ blocked: true, rule: entry });
      }
    }
  }

  // Temiz istek — logla ama geç
  pushLog({
    time: new Date().toISOString(),
    type: 'ALLOWED',
    label: 'İzin Verildi',
    color: '#22c55e',
    ip,
    payload: JSON.stringify({ query: req.query, body: req.body }).slice(0, 200),
    description: 'Hiçbir tehdit tespit edilmedi. İstek sunucuya iletildi.',
    blocked: false,
  });

  next();
}

app.use('/api', wafMiddleware);

// ── Demo endpoint ─────────────────────────────────────────────────────────────
app.get('/api/search', (req, res) => {
  res.json({ success: true, message: `Arama sonucu: "${req.query.q || ''}"` });
});

app.post('/api/login', (req, res) => {
  res.json({ success: true, message: 'Giriş isteği alındı (demo).' });
});

app.get('/api/file', (req, res) => {
  res.json({ success: true, message: `Dosya istendi: "${req.query.path || ''}"` });
});

app.post('/api/run', (req, res) => {
  res.json({ success: true, message: `Komut alındı: "${req.body.cmd || ''}"` });
});

// ── Start ─────────────────────────────────────────────────────────────────────
const PORT = 3000;
app.listen(PORT, () => {
  console.log(`WAF Demo çalışıyor → http://localhost:${PORT}`);
});
