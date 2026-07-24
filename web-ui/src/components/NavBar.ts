/**
 * Navigation bar component.
 *
 * Renders a sidebar navigation list with links to all major sections.
 * Links use hash-based routing (`#/`).
 */

export function NavBar(): HTMLElement {
  const nav = document.createElement('nav');
  nav.setAttribute('aria-label', 'Main navigation');

  const list = document.createElement('ul');
  list.className = 'sidebar-nav';

  const items: { href: string; label: string }[] = [
    { href: '#/', label: 'Dashboard' },
    { href: '#/keys', label: 'Keys (KMS)' },
    { href: '#/keys/generate', label: 'Generate Key' },
    { href: '#/profiles', label: 'Profiles (X.509)' },
    { href: '#/profiles/admit', label: 'Admit Profile' },
    { href: '#/policies/evaluate', label: 'Evaluate Policy' },
  ];

  for (const item of items) {
    const li = document.createElement('li');
    const a = document.createElement('a');
    a.href = item.href;
    a.textContent = item.label;
    li.appendChild(a);
    list.appendChild(li);
  }

  nav.appendChild(list);
  return nav;
}
