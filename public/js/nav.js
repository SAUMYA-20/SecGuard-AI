(function () {
  const path = location.pathname.replace(/\/+$/, '') || '/';
  document.querySelectorAll('[data-nav]').forEach((link) => {
    const href = link.getAttribute('href');
    const key = href.replace(/\/+$/, '') || '/';
    if (key === path || (key !== '/' && path.endsWith(key))) {
      link.classList.add('is-active');
    }
  });
})();
