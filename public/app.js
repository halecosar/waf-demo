const wafToggle   = document.getElementById('wafToggle');
const wafStatus   = document.getElementById('wafStatus');
const logContainer= document.getElementById('logContainer');
const blockedCount= document.getElementById('blockedCount');
const allowedCount= document.getElementById('allowedCount');
const clearBtn    = document.getElementById('clearBtn');
const damageModal = document.getElementById('damageModal');
const modalTitle  = document.getElementById('modalTitle');
const modalSub    = document.getElementById('modalSub');
const modalDesc   = document.getElementById('modalDesc');
const modalData   = document.getElementById('modalData');
const modalClose  = document.getElementById('modalClose');
const enableWafBtn= document.getElementById('enableWafBtn');

let blocked = 0, allowed = 0, attacked = 0;

// ── WAF toggle ────────────────────────────────────────────────────────────────
wafToggle.addEventListener('change', () => {
  if (wafToggle.checked) {
    wafStatus.textContent = 'AÇIK';
    wafStatus.className = 'status-on';
  } else {
    wafStatus.textContent = 'KAPALI ⚠️';
    wafStatus.className = 'status-off';
  }
});
function isWafOn() { return wafToggle.checked ? 'on' : 'off'; }

// ── Modal ─────────────────────────────────────────────────────────────────────
function showDamage(rule, damage) {
  modalTitle.textContent = damage?.title || 'Saldırı Başarılı!';
  modalSub.textContent   = rule.label;
  modalDesc.textContent  = damage?.description || rule.description || '';

  const d = damage?.data;
  if (typeof d === 'string') {
    modalData.textContent = d;
  } else if (d) {
    modalData.textContent = JSON.stringify(d, null, 2);
  } else {
    modalData.textContent = '(hasar verisi yok)';
  }

  damageModal.style.display = 'flex';
}

modalClose.addEventListener('click', () => { damageModal.style.display = 'none'; });
damageModal.addEventListener('click', e => { if (e.target === damageModal) damageModal.style.display = 'none'; });
enableWafBtn.addEventListener('click', () => {
  wafToggle.checked = true;
  wafToggle.dispatchEvent(new Event('change'));
  damageModal.style.display = 'none';
});

// ── SSE log stream ────────────────────────────────────────────────────────────
const evtSource = new EventSource('/logs/stream');
evtSource.onmessage = (e) => {
  const entry = JSON.parse(e.data);
  renderLog(entry);
};

// ── Render log entry ──────────────────────────────────────────────────────────
function renderLog(entry) {
  const empty = logContainer.querySelector('.log-empty');
  if (empty) empty.remove();

  let badgeClass, badgeText;
  if (entry.blocked) {
    blocked++;
    blockedCount.textContent = blocked;
    badgeClass = 'badge-blocked';
    badgeText  = 'ENGELLENDİ';
  } else if (entry.type === 'ALLOWED') {
    allowed++;
    allowedCount.textContent = allowed;
    badgeClass = 'badge-allowed';
    badgeText  = 'GECİRİLDİ';
  } else {
    // WAF kapalı, saldırı geçti
    attacked++;
    badgeClass = 'badge-attacked';
    badgeText  = 'SALDIRI GECTİ';
  }

  const time = new Date(entry.time).toLocaleTimeString('tr-TR');

  const div = document.createElement('div');
  div.className = 'log-entry';
  div.style.borderColor = entry.blocked ? 'var(--red)' : (entry.type === 'ALLOWED' ? 'var(--green)' : '#ff6b00');
  div.innerHTML = `
    <div class="entry-header">
      <span class="entry-type">${entry.label}</span>
      <span class="entry-badge ${badgeClass}">${badgeText}</span>
    </div>
    <div class="entry-time">${time} — IP: ${entry.ip}</div>
    <div class="entry-payload">${escHtml(entry.payload)}</div>
    <div class="entry-desc">${entry.description}</div>
  `;
  logContainer.prepend(div);
}

function escHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

// ── Handle fetch response ─────────────────────────────────────────────────────
function handleResponse(data, btn) {
  if (data.attacked && data.rule) {
    btn.style.outline = '2px solid #ff6b00';
    setTimeout(() => { btn.style.outline = ''; }, 800);
    showDamage(data.rule, data.damage);
  } else if (data.blocked) {
    btn.style.outline = '2px solid #ef4444';
    setTimeout(() => { btn.style.outline = ''; }, 600);
  } else {
    btn.style.outline = '2px solid #22c55e';
    setTimeout(() => { btn.style.outline = ''; }, 600);
  }
}

// ── Clear logs ────────────────────────────────────────────────────────────────
clearBtn.addEventListener('click', () => {
  blocked = 0; allowed = 0; attacked = 0;
  blockedCount.textContent = '0';
  allowedCount.textContent = '0';
  logContainer.innerHTML = `
    <div class="log-empty">
      <p>Log temizlendi.</p>
      <p>Sol panelden bir saldırı türü seçin.</p>
    </div>`;
});

// ── Normal payload buttons ────────────────────────────────────────────────────
document.querySelectorAll('.payload-btn:not(.ddos-btn):not(.post-btn)').forEach(btn => {
  btn.addEventListener('click', async () => {
    const endpoint = btn.dataset.endpoint
      .replace('{payload}', encodeURIComponent(btn.dataset.payload))
      .replace('{waf}', isWafOn());
    try {
      const res  = await fetch(endpoint);
      const data = await res.json();
      handleResponse(data, btn);
    } catch (err) { console.error(err); }
  });
});

// ── POST payload buttons ──────────────────────────────────────────────────────
document.querySelectorAll('.payload-btn.post-btn').forEach(btn => {
  btn.addEventListener('click', async () => {
    const endpoint = btn.dataset.endpoint.replace('{waf}', isWafOn());
    const bodyObj  = JSON.parse(btn.dataset.body);
    const key      = Object.keys(bodyObj)[0];
    bodyObj[key]   = btn.dataset.payload;
    try {
      const res  = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(bodyObj),
      });
      const data = await res.json();
      handleResponse(data, btn);
    } catch (err) { console.error(err); }
  });
});

// ── DDoS flood button ─────────────────────────────────────────────────────────
document.getElementById('ddosBtn').addEventListener('click', async function () {
  this.disabled = true;
  this.textContent = '⏳ Gönderiliyor…';

  const waf = isWafOn();
  const results = await Promise.all(
    Array.from({ length: 20 }, (_, i) =>
      fetch(`/api/search?q=flood${i}&waf=${waf}`)
        .then(r => r.json())
        .catch(() => ({}))
    )
  );

  // Eğer WAF kapalıysa ve rate limit geçtiyse hasar modalını göster
  const attacked = results.find(r => r.attacked && r.rule?.type === 'DDOS_RATE_LIMIT');
  if (attacked) showDamage(attacked.rule, attacked.damage);

  this.disabled = false;
  this.textContent = '🌊 Flood Başlat — 20 istek gönder';
});
