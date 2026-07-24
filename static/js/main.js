// ── Clock ────────────────────────────────────────────────────────────────────
function updateClock() {
  const el = document.getElementById('topbarTime');
  if (el) el.textContent = new Date().toLocaleTimeString('en-US', {hour12: false});
}
setInterval(updateClock, 1000);
updateClock();

// ── Sidebar toggle ────────────────────────────────────────────────────────────
const sidebar    = document.getElementById('sidebar');
const menuBtn    = document.getElementById('menuBtn');
const sideToggle = document.getElementById('sidebarToggle');
function toggleSidebar() { if (sidebar) sidebar.classList.toggle('open'); }
if (menuBtn)    menuBtn.addEventListener('click', toggleSidebar);
if (sideToggle) sideToggle.addEventListener('click', toggleSidebar);
document.addEventListener('click', e => {
  if (sidebar && sidebar.classList.contains('open') && !sidebar.contains(e.target) && e.target !== menuBtn)
    sidebar.classList.remove('open');
});

// ── Password visibility ───────────────────────────────────────────────────────
document.querySelectorAll('.eye-toggle').forEach(btn => {
  btn.addEventListener('click', () => {
    const wrap  = btn.closest('.input-icon-wrap');
    const input = wrap ? wrap.querySelector('input') : null;
    if (!input) return;
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    btn.querySelector('i').className = show ? 'fa fa-eye-slash' : 'fa fa-eye';
  });
});

// ── Password strength ─────────────────────────────────────────────────────────
const pwInput = document.getElementById('password');
const pwFill  = document.getElementById('strengthFill');
const pwText  = document.getElementById('strengthText');
if (pwInput && pwFill && pwText) {
  const levels = [
    {color:'#ff3b5c', label:'Very Weak'},
    {color:'#ff8800', label:'Weak'},
    {color:'#ffd700', label:'Fair'},
    {color:'#00dcff', label:'Strong'},
    {color:'#00ff88', label:'Very Strong'},
  ];
  pwInput.addEventListener('input', () => {
    const v = pwInput.value;
    let s = 0;
    if (v.length >= 8) s++;
    if (/[A-Z]/.test(v)) s++;
    if (/[a-z]/.test(v)) s++;
    if (/\d/.test(v)) s++;
    if (/[@$!%*?&^#]/.test(v)) s++;
    const lvl = levels[Math.max(0, s - 1)];
    pwFill.style.width = (s / 5 * 100) + '%';
    pwFill.style.background = lvl.color;
    pwText.textContent = v.length ? lvl.label : '';
    pwText.style.color = lvl.color;
  });
}

// ── Stat counters ─────────────────────────────────────────────────────────────
document.querySelectorAll('.stat-val[data-count]').forEach(el => {
  const target = parseInt(el.getAttribute('data-count'), 10);
  if (isNaN(target)) return;
  let current = 0;
  const step  = Math.max(1, Math.ceil(target / 40));
  const timer = setInterval(() => {
    current = Math.min(current + step, target);
    el.textContent = current;
    if (current >= target) clearInterval(timer);
  }, 30);
});

// ── Auto-dismiss alerts ───────────────────────────────────────────────────────
document.querySelectorAll('.alert').forEach(alert => {
  setTimeout(() => {
    alert.style.transition = 'opacity 0.5s, transform 0.5s';
    alert.style.opacity = '0';
    alert.style.transform = 'translateY(-8px)';
    setTimeout(() => alert.remove(), 500);
  }, 6000);
});

// ── Confirm delete ────────────────────────────────────────────────────────────
document.querySelectorAll('.delete-form').forEach(form => {
  form.addEventListener('submit', e => {
    if (!confirm('Are you sure? This cannot be undone.')) e.preventDefault();
  });
});

// ── Ripple ────────────────────────────────────────────────────────────────────
document.querySelectorAll('.btn').forEach(btn => {
  btn.style.position = 'relative';
  btn.style.overflow = 'hidden';
  btn.addEventListener('click', function(e) {
    const ripple = document.createElement('span');
    const rect   = btn.getBoundingClientRect();
    const size   = Math.max(rect.width, rect.height);
    ripple.style.cssText = `
      position:absolute;border-radius:50%;pointer-events:none;
      width:${size}px;height:${size}px;
      top:${e.clientY-rect.top-size/2}px;left:${e.clientX-rect.left-size/2}px;
      background:rgba(255,255,255,0.15);transform:scale(0);
      animation:rippleAnim 0.5s linear;
    `;
    btn.appendChild(ripple);
    setTimeout(() => ripple.remove(), 500);
  });
});
if (!document.getElementById('rippleStyle')) {
  const s = document.createElement('style');
  s.id = 'rippleStyle';
  s.textContent = '@keyframes rippleAnim{to{transform:scale(2);opacity:0;}}';
  document.head.appendChild(s);
}

// ── Table row fade-in ─────────────────────────────────────────────────────────
document.querySelectorAll('tbody tr').forEach((tr, i) => {
  tr.style.animation = `fadeSlideUp 0.4s ease ${i * 0.03}s both`;
});

// ── SESSION TIMEOUT ────────────────────────────────────────────────────────────
const WARNING_BEFORE = 120; // show warning 2 min before expiry
let sessionRemaining = null;
let sessionWarningShown = false;

function formatTime(seconds) {
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return `${m}:${String(s).padStart(2,'0')}`;
}

async function checkSession() {
  try {
    const resp = await fetch('/api/session-status');
    if (!resp.ok) return;
    const data = await resp.json();
    sessionRemaining = data.remaining_seconds;

    // Update sidebar timer
    const st = document.getElementById('sidebarTimer');
    if (st) st.textContent = formatTime(sessionRemaining);

    // Show warning banner
    const warn = document.getElementById('sessionWarning');
    const cd   = document.getElementById('sessionCountdown');
    if (warn && cd) {
      if (sessionRemaining <= WARNING_BEFORE && sessionRemaining > 0) {
        warn.style.display = 'flex';
        cd.textContent = formatTime(sessionRemaining);
        sessionWarningShown = true;
      } else if (sessionRemaining > WARNING_BEFORE) {
        warn.style.display = 'none';
        sessionWarningShown = false;
      }
    }

    // Auto-redirect if expired
    if (sessionRemaining <= 0) {
      window.location.href = '/login';
    }
  } catch(e) { /* ignore network errors */ }
}

async function extendSession() {
  try {
    await fetch('/api/heartbeat', {method:'POST', headers:{'X-CSRFToken': getCSRFToken()}});
    sessionRemaining = null;
    const warn = document.getElementById('sessionWarning');
    if (warn) warn.style.display = 'none';
    sessionWarningShown = false;
  } catch(e) {}
}

function getCSRFToken() {
  const el = document.querySelector('[name=csrf_token]');
  return el ? el.value : '';
}

// Poll session status every 30 seconds
if (document.getElementById('sidebarTimer')) {
  checkSession();
  setInterval(checkSession, 30000);
}

// Heartbeat on user activity (throttled)
let heartbeatThrottle = null;
document.addEventListener('mousemove', () => {
  if (!heartbeatThrottle) {
    heartbeatThrottle = setTimeout(() => {
      heartbeatThrottle = null;
      if (sessionRemaining !== null && sessionRemaining < WARNING_BEFORE * 3) {
        extendSession();
      }
    }, 5000);
  }
});
