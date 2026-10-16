// ============================================================
// AINT-RS (ANTARES) — Frontend Application
// ============================================================

// ---------- Theme Management ----------
(function initTheme() {
    const saved = localStorage.getItem('antares-theme') || 'dark';
    document.documentElement.setAttribute('data-theme', saved);
})();

function toggleTheme() {
    const current = document.documentElement.getAttribute('data-theme') || 'dark';
    const next = current === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    localStorage.setItem('antares-theme', next);
    updateThemeIcon();
}

function updateThemeIcon() {
    const icons = document.querySelectorAll('[data-theme-icon]');
    const theme = document.documentElement.getAttribute('data-theme') || 'dark';
    icons.forEach(el => el.textContent = theme === 'dark' ? '☀️' : '🌙');
}

document.addEventListener('DOMContentLoaded', updateThemeIcon);

// ---------- Tab Switching ----------
function switchTab(groupId, tabName) {
    const group = document.getElementById(groupId);
    if (!group) return;
    group.querySelectorAll('button').forEach(btn => {
        btn.classList.toggle('active', btn.dataset.tab === tabName);
    });
}

// ---------- Event Selection ----------
function selectEvent(element) {
    document.querySelectorAll('.event-row').forEach(el => el.classList.remove('selected'));
    element.classList.add('selected');
}

// ---------- Toast Notifications ----------
function toast(message, type = 'info', duration = 3000) {
    let container = document.getElementById('toast-container');
    if (!container) {
        container = document.createElement('div');
        container.id = 'toast-container';
        container.style.cssText = 'position:fixed;bottom:24px;right:24px;z-index:9999;display:flex;flex-direction:column;gap:8px;pointer-events:none';
        document.body.appendChild(container);
    }

    const colors = { info: '#58a6ff', success: '#3fb950', warning: '#f0883e', error: '#f85149' };
    const icons = { info: 'ℹ️', success: '✅', warning: '⚠️', error: '❌' };

    const el = document.createElement('div');
    el.style.cssText = `
        background: var(--surface);
        color: var(--text);
        padding: 12px 18px;
        border-radius: 10px;
        box-shadow: var(--shadow-lg);
        border-left: 3px solid ${colors[type] || colors.info};
        font-size: 13px;
        font-weight: 500;
        display: flex;
        align-items: center;
        gap: 10px;
        min-width: 260px;
        pointer-events: auto;
        animation: slideIn 0.3s ease-out;
    `;
    el.innerHTML = `<span>${icons[type] || icons.info}</span><span>${message}</span>`;
    container.appendChild(el);

    setTimeout(() => {
        el.style.opacity = '0';
        el.style.transform = 'translateX(20px)';
        el.style.transition = 'all 0.3s';
        setTimeout(() => el.remove(), 300);
    }, duration);
}

// ---------- API Helper ----------
async function api(endpoint, options = {}) {
    try {
        const res = await fetch(endpoint, {
            headers: { 'Content-Type': 'application/json' },
            ...options
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return await res.json();
    } catch (e) {
        console.error('API error:', e);
        return null;
    }
}

// ---------- Number Animation ----------
function animateNumber(el, target, duration = 800) {
    const start = parseInt(el.textContent.replace(/,/g, '')) || 0;
    const range = target - start;
    const startTime = performance.now();

    function tick(now) {
        const elapsed = now - startTime;
        const progress = Math.min(elapsed / duration, 1);
        const eased = 1 - Math.pow(1 - progress, 3);
        const current = Math.round(start + range * eased);
        el.textContent = current.toLocaleString();
        if (progress < 1) requestAnimationFrame(tick);
    }
    requestAnimationFrame(tick);
}

// ---------- Inject Animations ----------
(function injectAnimations() {
    const style = document.createElement('style');
    style.textContent = `
        @keyframes slideIn {
            from { opacity: 0; transform: translateX(20px); }
            to   { opacity: 1; transform: translateX(0); }
        }
    `;
    document.head.appendChild(style);
})();

console.log('✅ ANTARES frontend loaded');
