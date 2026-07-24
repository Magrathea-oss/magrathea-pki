/**
 * Layout component — shell with sidebar navigation and main content area.
 *
 * Renders a sidebar nav container and a `<main>` content slot.
 * The `nav` argument is a rendered HTMLElement (e.g. from NavBar).
 */

export interface LayoutOptions {
  nav: HTMLElement;
}

export function Layout({ nav }: LayoutOptions): HTMLElement {
  const sidebar = document.createElement('aside');
  sidebar.className = 'sidebar';
  sidebar.appendChild(nav);

  const main = document.createElement('main');
  main.className = 'main-content';

  const layout = document.createElement('div');
  layout.className = 'app-shell';
  layout.appendChild(sidebar);
  layout.appendChild(main);

  return layout;
}
