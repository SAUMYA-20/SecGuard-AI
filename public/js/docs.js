document.querySelectorAll('.docs-nav-link').forEach((link) => {
  link.addEventListener('click', () => {
    document.querySelectorAll('.docs-nav-link').forEach((item) => item.classList.remove('active'));
    link.classList.add('active');
  });
});

const search = document.getElementById('docsSearch');
if (search) {
  search.addEventListener('input', (event) => {
    const query = event.target.value.toLowerCase();
    document.querySelectorAll('.doc-section').forEach((section) => {
      section.style.display = section.textContent.toLowerCase().includes(query) ? 'block' : 'none';
    });
  });
}
