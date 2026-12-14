/* CyberShield – all analysis runs locally. Passwords are never stored, logged, or put in URLs. */
'use strict';

const $ = (id) => document.getElementById(id);
const LEVELS = [
  { name: 'Very Weak', color: '#f87171' },
  { name: 'Weak', color: '#fb923c' },
  { name: 'Medium', color: '#fbbf24' },
  { name: 'Strong', color: '#22d3ee' },
  { name: 'Very Strong', color: '#34d399' },
];
let lastReport = null; // scores and advice only, never the password
const hasZxcvbn = typeof window.zxcvbn === 'function';

/* ---------- Helpers ---------- */
function toast(msg, type = 'ok') {
  const t = document.createElement('div');
  t.className = 'toast' + (type === 'error' ? ' error' : '');
  t.textContent = msg;
  $('toasts').appendChild(t);
  setTimeout(() => t.remove(), 3200);
}

function fmtNum(n) {
  if (!isFinite(n)) return 'Too large to display';
  return n < 1e15 ? Math.round(n).toLocaleString() : n.toExponential(2).replace('e+', ' × 10^');
}

/* Detect runs of 3+ consecutive ascending/descending characters (abc, 321) */
function hasSequence(pw) {
  const s = pw.toLowerCase();
  for (let i = 0; i < s.length - 2; i++) {
    const d1 = s.charCodeAt(i + 1) - s.charCodeAt(i);
    const d2 = s.charCodeAt(i + 2) - s.charCodeAt(i + 1);
    if (Math.abs(d1) === 1 && d1 === d2) return true;
  }
  return /qwert|asdfg|zxcvb/i.test(pw);
}

/* Basic fallback used only if zxcvbn failed to load (e.g. offline) */
function fallbackAnalyze(pw) {
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/\d/.test(pw)) pool += 10;
  if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
  const bits = pw.length * Math.log2(pool || 1);
  const score = bits < 28 ? 0 : bits < 40 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
  return { score, guesses: null, crack_times_display: null, sequence: [], feedback: { warning: '', suggestions: [] }, fallback: true };
}

/* ---------- Analysis ---------- */
function analyze(pw) {
  const z = hasZxcvbn ? window.zxcvbn(pw.slice(0, 100)) : fallbackAnalyze(pw);
  const common = (z.sequence || []).some((m) => m.dictionary_name === 'passwords' && m.rank <= 10000);
  const checks = [
    ['At least 12 characters', pw.length >= 12],
    ['At least one uppercase letter', /[A-Z]/.test(pw)],
    ['At least one lowercase letter', /[a-z]/.test(pw)],
    ['At least one number', /\d/.test(pw)],
    ['At least one special character', /[^A-Za-z0-9]/.test(pw)],
    ['No obvious sequential patterns', !hasSequence(pw)],
    ['No excessive character repetition', !/(.)\1{2,}/.test(pw)],
    ['Not a commonly used password', !common],
  ];
  return { z, checks, common };
}

function renderChecklist(checks) {
  const ul = $('checklist');
  ul.innerHTML = '';
  checks.forEach(([label, ok]) => {
    const li = document.createElement('li');
    li.className = ok ? 'pass' : 'fail';
    const ic = document.createElement('span');
    ic.className = 'ic';
    ic.textContent = ok ? '✓' : '✕';
    ic.setAttribute('aria-label', ok ? 'Passed' : 'Not met');
    const tx = document.createElement('span');
    tx.textContent = label;
    li.append(ic, tx);
    ul.appendChild(li);
  });
}

function fillDl(dl, rows) {
  dl.innerHTML = '';
  rows.forEach(([k, v]) => {
    const dt = document.createElement('dt'); dt.textContent = k;
    const dd = document.createElement('dd'); dd.textContent = v;
    dl.append(dt, dd);
  });
}

function buildRecs(pw, a) {
  const r = [];
  const { z, checks } = a;
  if (pw.length < 12) r.push('Your password is too short. Use a longer passphrase of 14+ characters or 4+ random words.');
  if (!checks[5][1]) r.push('Avoid predictable sequences such as 12345, abcde, or qwerty.');
  if (!checks[6][1]) r.push('Avoid repeating the same character several times in a row.');
  if (a.common) r.push('This is a commonly used password. Attackers try these first, so pick something unique.');
  if (z.feedback && z.feedback.warning) r.push('Warning: ' + z.feedback.warning + '.');
  (z.feedback?.suggestions || []).forEach((s) => r.push(s));
  if (z.score < 3) r.push('Add more unpredictability: unrelated words, or characters from the generator below.');
  r.push('Avoid personal information such as names, birthdays, or pet names.');
  r.push('Do not reuse this password across different accounts.');
  r.push('Use a password manager to create and store unique passwords.');
  r.push('Enable two-factor authentication wherever it is offered.');
  return [...new Set(r)];
}

function renderEmpty() {
  lastReport = null;
  $('meterBar').style.width = '0';
  $('meterWrap').setAttribute('aria-valuenow', '0');
  $('level').textContent = 'Enter a password to begin.';
  $('level').style.color = '';
  $('dashEmpty').hidden = false; $('dashCols').hidden = true;
  $('crackEmpty').hidden = false; $('crackStats').hidden = true;
  $('recList').innerHTML = '<li class="empty">Enter a password to get tailored advice.</li>';
  resetBreach();
}

function onInput() {
  const pw = $('pw').value;
  resetBreach();
  if (!pw) return renderEmpty();
  const a = analyze(pw);
  const lv = LEVELS[a.z.score];

  $('meterBar').style.width = (a.z.score + 1) * 20 + '%';
  $('meterBar').style.background = lv.color;
  $('meterWrap').setAttribute('aria-valuenow', String(a.z.score));
  $('level').textContent = 'Strength: ' + lv.name + (a.z.fallback ? ' (basic estimate; zxcvbn failed to load)' : '');
  $('level').style.color = lv.color;

  $('dashEmpty').hidden = true; $('dashCols').hidden = false;
  renderChecklist(a.checks);
  const patterns = [...new Set((a.z.sequence || []).map((m) => m.pattern))];
  fillDl($('stats'), [
    ['Length', pw.length + ' characters'],
    ['Unique characters', new Set(pw).size],
    ['Uppercase / lowercase', (pw.match(/[A-Z]/g) || []).length + ' / ' + (pw.match(/[a-z]/g) || []).length],
    ['Numbers / symbols', (pw.match(/\d/g) || []).length + ' / ' + (pw.match(/[^A-Za-z0-9]/g) || []).length],
    ['Patterns found', patterns.length ? patterns.join(', ') : 'none detected'],
    ['Predictability', ['Extremely high', 'High', 'Moderate', 'Low', 'Very low'][a.z.score]],
  ]);

  $('crackEmpty').hidden = true; $('crackStats').hidden = false;
  const t = a.z.crack_times_display;
  fillDl($('crackStats'), [
    ['Estimated guesses', a.z.guesses ? fmtNum(a.z.guesses) : 'Unavailable'],
    ['Security rating', lv.name],
    ['Online, throttled (100/hour)', t ? t.online_throttling_100_per_hour : 'Unavailable'],
    ['Online, unthrottled (10/sec)', t ? t.online_no_throttling_10_per_second : 'Unavailable'],
    ['Offline, slow hash (10⁴/sec)', t ? t.offline_slow_hashing_1e4_per_second : 'Unavailable'],
    ['Offline, fast hash (10¹⁰/sec)', t ? t.offline_fast_hashing_1e10_per_second : 'Unavailable'],
  ]);

  const recs = buildRecs(pw, a);
  lastReport = { a, len: pw.length, recs };
  const list = $('recList');
  list.innerHTML = '';
  recs.forEach((txt) => { const li = document.createElement('li'); li.textContent = txt; list.appendChild(li); });
}

/* ---------- Secure generator ---------- */
/* Unbiased random integer in [0, max) via rejection sampling on crypto.getRandomValues */
function secureInt(max) {
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  do { crypto.getRandomValues(buf); } while (buf[0] >= limit);
  return buf[0] % max;
}

function generatePassword() {
  const amb = $('oAmb').checked ? /[0OlI]/g : null;
  const strip = (s) => (amb ? s.replace(amb, '') : s);
  const sets = [];
  if ($('oUp').checked) sets.push(strip('ABCDEFGHIJKLMNOPQRSTUVWXYZ'));
  if ($('oLo').checked) sets.push(strip('abcdefghijklmnopqrstuvwxyz'));
  if ($('oNum').checked) sets.push(strip('0123456789'));
  if ($('oSym').checked) sets.push('!@#$%^&*()-_=+[]{};:,.?');
  if (!sets.length) return null;
  const len = +$('len').value;
  const all = sets.join('');
  const chars = sets.map((s) => s[secureInt(s.length)]); // guarantee each selected category
  while (chars.length < len) chars.push(all[secureInt(all.length)]);
  for (let i = chars.length - 1; i > 0; i--) { // Fisher–Yates shuffle with secure randomness
    const j = secureInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

function regen() {
  if ($('mode').value === 'pp') return regenPassphrase();
  if (!window.crypto?.getRandomValues) return toast('Secure randomness is not available in this browser.', 'error');
  const p = generatePassword();
  if (!p) { $('genOut').textContent = '—'; $('genStrength').textContent = 'Select at least one character type.'; return toast('Select at least one character type.', 'error'); }
  $('genOut').textContent = p;
  if (hasZxcvbn) {
    const s = window.zxcvbn(p).score;
    $('genStrength').textContent = 'Strength: ' + LEVELS[s].name;
    $('genStrength').style.color = LEVELS[s].color;
  } else $('genStrength').textContent = '';
}

async function copyGenerated() {
  const v = $('genOut').textContent;
  if (!v || v === '—') return toast('Generate a password first.', 'error');
  try { await navigator.clipboard.writeText(v); toast('Password copied.'); }
  catch { toast('Copy failed. Select the text and copy it manually.', 'error'); }
}

/* ---------- HIBP breach check (k-anonymity) ---------- */
function resetBreach() {
  $('breachOut').className = 'breach';
  $('breachOut').innerHTML = '<span class="empty">No check run yet.</span>';
}

async function sha1Hex(str) {
  const buf = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(str));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

async function checkBreach() {
  const out = $('breachOut'), btn = $('breachBtn');
  const pw = $('pw').value;
  if (!pw) { out.className = 'breach err'; out.textContent = 'Enter a password in the checker first.'; return toast('Enter a password first.', 'error'); }
  if (!window.crypto?.subtle) { out.className = 'breach err'; out.textContent = 'Hashing needs a secure context. Use HTTPS or localhost.'; return; }
  btn.disabled = true;
  out.className = 'breach';
  out.innerHTML = '<span class="spin"></span>Checking…';
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 10000);
  try {
    const hash = await sha1Hex(pw);
    const prefix = hash.slice(0, 5), suffix = hash.slice(5); // only the prefix leaves the browser
    const res = await fetch('https://api.pwnedpasswords.com/range/' + prefix, { headers: { 'Add-Padding': 'true' }, signal: ctrl.signal });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const line = (await res.text()).split('\n').map((l) => l.trim().split(':')).find((p) => p[0] === suffix);
    const count = line ? parseInt(line[1], 10) : 0;
    if (count > 0) {
      out.className = 'breach bad';
      out.textContent = 'Found in known breaches ' + count.toLocaleString() + ' times. Do not use this password anywhere.';
    } else {
      out.className = 'breach ok';
      out.textContent = 'Not found in known breaches. That does not guarantee it is strong or safe, so keep it unique.';
    }
  } catch (e) {
    out.className = 'breach err';
    out.textContent = 'Could not reach the breach database (' + (e.name === 'AbortError' ? 'timed out' : 'network error') + '). No result was obtained, so try again later.';
    toast('Breach check failed.', 'error');
  } finally { clearTimeout(timer); btn.disabled = false; }
}

/* ---------- Extra: passphrase generator ---------- */
const WORDS = [...new Set(('able acid aged also arch area atom aunt avid away baby back bake bald band bank barn base bath beam bean bear beef bell belt bike bird blue boat bold bolt bone book boot bowl brick brook buzz cafe cake calm camp card cave chef chip city clay clip clock cloud coal coat coin cold comb cook cool copper coral cork crab crew crop cube dart dawn deer desk dice dish dock door dove draft drum duck dust eagle echo edge elm ember fair farm fern fig fish flag flax foam fog fork fort fox frog gale gate gem gift glass glow goat gold grape grass gull hawk hazel heron hill honey hook horn ice inch iron isle ivory jade jazz jelly kite lake lamp lark leaf lemon lime lion loft lynx maple marsh mesa mint moon moss moth nest noble oak oasis olive onyx orbit otter owl palm pearl pine plum pond quail quilt rain reef ridge river robin rose sage sand seal shell silk snow spark stone storm tide tiger toast tulip vine wave willow wolf yarn zebra').split(' '))];

function regenPassphrase() {
  if (!window.crypto?.getRandomValues) return toast('Secure randomness is not available in this browser.', 'error');
  const n = +$('wc').value;
  const words = Array.from({ length: n }, () => {
    const w = WORDS[secureInt(WORDS.length)];
    return $('capW').checked ? w[0].toUpperCase() + w.slice(1) : w;
  });
  let out = words.join($('sep').value);
  let bits = n * Math.log2(WORDS.length);
  if ($('addNum').checked) { out += $('sep').value.trim() + secureInt(100); bits += Math.log2(100); }
  $('genOut').textContent = out;
  $('genStrength').style.color = '';
  $('genStrength').textContent = '≈ ' + Math.round(bits) + ' bits of entropy from a ' + WORDS.length + '-word list. Aim for 60+ bits; add words to raise it.';
}

function setMode() {
  const pp = $('mode').value === 'pp';
  $('pwOpts').hidden = pp; $('ppOpts').hidden = !pp;
  regen();
}

/* ---------- Extra: downloadable report (no password inside) ---------- */
function downloadReport() {
  if (!lastReport) return toast('Analyze a password first.', 'error');
  const { a, len, recs } = lastReport;
  const t = a.z.crack_times_display;
  const lines = [
    'CyberShield Security Report', 'Generated: ' + new Date().toLocaleString(), '',
    'Strength: ' + LEVELS[a.z.score].name + ' (score ' + a.z.score + '/4)',
    'Length: ' + len + ' characters',
    'Estimated guesses: ' + (a.z.guesses ? fmtNum(a.z.guesses) : 'unavailable'),
    ...(t ? ['Offline, slow hash: ' + t.offline_slow_hashing_1e4_per_second, 'Offline, fast hash: ' + t.offline_fast_hashing_1e10_per_second] : []),
    '', 'Checklist:', ...a.checks.map(([l, ok]) => (ok ? '[x] ' : '[ ] ') + l),
    '', 'Recommendations:', ...recs.map((r) => '- ' + r),
    '', 'Crack times are approximations. This report never contains your password.',
  ];
  const url = URL.createObjectURL(new Blob([lines.join('\n')], { type: 'text/plain' }));
  const link = document.createElement('a');
  link.href = url; link.download = 'cybershield-report.txt';
  document.body.appendChild(link); link.click(); link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  toast('Report downloaded.');
}

/* ---------- Extra: self-audit ---------- */
const AUDIT = ['I use a password manager', 'Every account has a unique password', 'My email account has two-factor authentication', 'My banking accounts have two-factor authentication',
  'I use an authenticator app or security key instead of SMS where possible', 'I keep my devices and apps updated', 'I have saved recovery codes somewhere safe'];

function initAudit() {
  const ul = $('auditList');
  AUDIT.forEach((txt) => {
    const li = document.createElement('li');
    const lb = document.createElement('label');
    const cb = document.createElement('input'); cb.type = 'checkbox';
    cb.addEventListener('change', updateAudit);
    const sp = document.createElement('span'); sp.textContent = txt;
    lb.append(cb, sp); li.appendChild(lb); ul.appendChild(li);
  });
  updateAudit();
}

function updateAudit() {
  const done = $('auditList').querySelectorAll('input:checked').length;
  const pct = Math.round((done / AUDIT.length) * 100);
  $('auditBar').style.width = pct + '%';
  $('auditBar').style.background = pct < 40 ? '#f87171' : pct < 75 ? '#fbbf24' : '#34d399';
  $('auditWrap').setAttribute('aria-valuenow', String(pct));
  $('auditMsg').textContent = done + ' of ' + AUDIT.length + ' habits in place. ' +
    (done === AUDIT.length ? 'Excellent. Review these habits every few months.' : 'Start with two-factor authentication on your email.');
}

/* ---------- Extra: theme (only the theme name is saved) ---------- */
function setTheme(t) {
  document.documentElement.dataset.theme = t;
  $('themeBtn').textContent = t === 'light' ? '☾' : '☀';
  $('themeBtn').setAttribute('aria-label', 'Switch to ' + (t === 'light' ? 'dark' : 'light') + ' theme');
  try { localStorage.setItem('cs-theme', t); } catch { /* storage unavailable: ignore */ }
}

/* ---------- Wiring ---------- */
function clearPassword() { $('pw').value = ''; renderEmpty(); }

$('pw').addEventListener('input', onInput);
$('toggle').addEventListener('click', () => {
  const show = $('pw').type === 'password';
  $('pw').type = show ? 'text' : 'password';
  $('toggle').textContent = show ? 'Hide' : 'Show';
  $('toggle').setAttribute('aria-pressed', String(show));
});
$('clear').addEventListener('click', () => { clearPassword(); $('pw').focus(); toast('Checker cleared.'); });
$('breachBtn').addEventListener('click', checkBreach);
$('regen').addEventListener('click', regen);
$('copy').addEventListener('click', copyGenerated);
$('len').addEventListener('input', () => { $('lenVal').textContent = $('len').value; regen(); });
['oUp', 'oLo', 'oNum', 'oSym', 'oAmb'].forEach((id) => $(id).addEventListener('change', regen));
window.addEventListener('pagehide', () => { $('pw').value = ''; $('genOut').textContent = '—'; }); // don't retain passwords

$('menuBtn').addEventListener('click', () => {
  const open = $('navLinks').classList.toggle('open');
  $('menuBtn').setAttribute('aria-expanded', String(open));
});
$('navLinks').addEventListener('click', () => { $('navLinks').classList.remove('open'); $('menuBtn').setAttribute('aria-expanded', 'false'); });

/* Hero caption: a small, honest counter that makes the "nothing stored" point */
(function ticker() {
  if (matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  let n = 0;
  setInterval(() => { n += 7919; $('heroTicker').textContent = n.toLocaleString() + ' guesses tried · 0 passwords stored'; }, 120);
})();

$('mode').addEventListener('change', setMode);
['wc', 'sep', 'capW', 'addNum'].forEach((id) => $(id).addEventListener('input', () => { $('wcVal').textContent = $('wc').value; regen(); }));
$('reportBtn').addEventListener('click', downloadReport);
$('themeBtn').addEventListener('click', () => setTheme(document.documentElement.dataset.theme === 'light' ? 'dark' : 'light'));
let savedTheme = null; try { savedTheme = localStorage.getItem('cs-theme'); } catch { /* ignore */ }
setTheme(savedTheme === 'light' ? 'light' : 'dark');
initAudit();
$('yr').textContent = new Date().getFullYear();
if (!hasZxcvbn) toast('zxcvbn could not load; using a basic estimator.', 'error');
renderEmpty();
regen();
