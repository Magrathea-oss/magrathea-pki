/**
 * Shared view types for Magrathea PKI Trust Engine UI views.
 */

export interface View {
  /** Render the view into the given container element. */
  render(container: HTMLElement, params?: Record<string, string>): void;

  /** Optional cleanup before the view is removed. */
  destroy?(): void;
}

/**
 * Utility: render a loading spinner placeholder into a container.
 */
export function showLoading(container: HTMLElement): void {
  container.innerHTML = `<div class="status status-loading"><span class="spinner"></span> Loading…</div>`;
}

/**
 * Utility: render an error card into a container.
 */
export function showError(container: HTMLElement, message: string): void {
  container.innerHTML = `<div class="status status-error"><strong>Error:</strong> ${escapeHtml(message)}</div>`;
}

/**
 * Utility: render an empty-state card.
 */
export function showEmpty(container: HTMLElement, message: string): void {
  container.innerHTML = `<div class="status status-empty">${escapeHtml(message)}</div>`;
}

/**
 * Minimal HTML-escaping for safe interpolation.
 */
function escapeHtml(s: string): string {
  return s
    .replace(/&/g, '&')
    .replace(/</g, '<')
    .replace(/>/g, '>')
    .replace(/"/g, '"');
}
