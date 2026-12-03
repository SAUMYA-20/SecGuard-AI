(() => {
  const storageKey = 'secguard_landing_theme';
  const root = document.documentElement;
  const toggle = document.getElementById('themeToggle');
  const label = toggle.querySelector('.theme-toggle-label');

  root.dataset.theme = localStorage.getItem(storageKey) === 'dark' ? 'dark' : 'light';

  function updateToggle() {
    const isDark = root.dataset.theme === 'dark';
    label.textContent = `${isDark ? 'Light' : 'Dark'} mode`;
    toggle.setAttribute('aria-label', `Switch to ${isDark ? 'light' : 'dark'} mode`);
    toggle.setAttribute('aria-pressed', String(isDark));
  }

  updateToggle();
  toggle.addEventListener('click', () => {
    root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
    localStorage.setItem(storageKey, root.dataset.theme);
    updateToggle();
  });
})();
