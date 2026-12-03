(function () {
  const path = location.pathname.replace(/\/+$/, '') || '/';
  document.querySelectorAll('[data-nav]').forEach((link) => {
    const href = link.getAttribute('href');
    const key = href.replace(/\/+$/, '') || '/';
    if (key === path || (key !== '/' && path.endsWith(key))) {
      link.classList.add('is-active');
    }
  });

  const savedTheme = localStorage.getItem('secguard_theme') || 'light';
  document.documentElement.setAttribute('data-theme', savedTheme);

  const btn = document.getElementById('pageThemeToggle');
  if (btn) {
    const syncLabel = (t) => {
      btn.textContent = t === 'dark' ? 'Light mode' : 'Dark mode';
    };
    syncLabel(savedTheme);
    btn.addEventListener('click', () => {
      const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      localStorage.setItem('secguard_theme', next);
      syncLabel(next);
    });
  }
})();
