// SPDX-License-Identifier: Apache-2.0
//
// The script of quickstart.html. The site's Content-Security-Policy refuses
// inline scripts and onclick attributes, so it has to be a file of its own.

for (const button of document.querySelectorAll('.code-copy')) {
  button.addEventListener('click', async () => {
    const code = button.closest('.code-block').querySelector('pre').cloneNode(true);
    // The "$ " in front of a command is for reading. A shell refuses it.
    for (const prompt of code.querySelectorAll('[class="bash-$"]')) prompt.remove();
    await navigator.clipboard.writeText(code.textContent);
    button.textContent = 'Copied!';
    setTimeout(() => { button.textContent = 'Copy'; }, 2000);
  });
}

// Marks the section being read in the sidebar.
const observer = new IntersectionObserver((entries) => {
  for (const { isIntersecting, target } of entries) {
    const link = document.querySelector(`.sidebar a[href="#${target.id}"]`);
    if (!isIntersecting || !link) continue;
    document.querySelector('.sidebar a.active')?.classList.remove('active');
    link.classList.add('active');
  }
}, { rootMargin: '-20% 0px -70% 0px' });
for (const heading of document.querySelectorAll('h2[id]')) observer.observe(heading);
