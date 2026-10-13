// AINT-RS — Theme Management
(function() {
    const savedTheme = localStorage.getItem('theme') || 'light';
    document.documentElement.setAttribute('data-theme', savedTheme);

    window.toggleTheme = function() {
        const current = document.documentElement.getAttribute('data-theme');
        const next = current === 'dark' ? 'light' : 'dark';
        document.documentElement.setAttribute('data-theme', next);
        localStorage.setItem('theme', next);
        updateToggleIcon();
    };

    window.updateToggleIcon = function() {
        const btn = document.querySelector('.theme-toggle');
        if (!btn) return;
        const theme = document.documentElement.getAttribute('data-theme');
        btn.textContent = theme === 'dark' ? '☀️' : '🌙';
    };

    document.addEventListener('DOMContentLoaded', updateToggleIcon);
})();
