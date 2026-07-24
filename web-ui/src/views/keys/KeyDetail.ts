/**
 * Key detail view.
 *
 * Shows key metadata and HATEOAS links.
 * Actions: sign, verify, destroy.
 */

import { KmsApi } from '@api/kms';
import { type View, showLoading, showError } from '../types';

export class KeyDetailView implements View {
  private api = new KmsApi();

  render(container: HTMLElement, params?: Record<string, string>): void {
    const keyId = params?.keyId;
    if (!keyId) {
      showError(container, 'Missing key ID');
      return;
    }

    showLoading(container);
    this.loadKey(container, keyId);
  }

  private async loadKey(container: HTMLElement, keyId: string): Promise<void> {
    try {
      const key = await this.api.getKey(keyId);
      this.renderDetail(container, key);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Unknown error';
      showError(container, `Failed to load key: ${msg}`);
    }
  }

  private renderDetail(container: HTMLElement, key: import('@api/kms').KeyResponse): void {
    const links = key._links ?? {};
    const actionsHtml = Object.entries(links)
      .map(([rel, link]) => {
        const href = Array.isArray(link) ? link[0].href : link.href;
        return `<a href="${href}" class="btn btn-sm">${rel}</a>`;
      })
      .join('');

    container.innerHTML = `
      <div class="page-header">
        <h1>Key: ${key.id}</h1>
        <a href="#/keys" class="btn btn-secondary">Back to Keys</a>
      </div>
      <div class="card detail-card">
        <div class="key-details">
          <p><strong>ID:</strong> ${key.id}</p>
          <p><strong>Type:</strong> ${key.type}</p>
          <p><strong>Algorithm:</strong> ${key.algorithm}</p>
          <p><strong>State:</strong> <span class="status-badge status-${key.state}">${key.state}</span></p>
          ${key.label ? `<p><strong>Label:</strong> ${key.label}</p>` : ''}
          ${key.usages ? `<p><strong>Usages:</strong> ${key.usages.join(', ')}</p>` : ''}
          <p><strong>Created:</strong> ${new Date(key.created).toLocaleString()}</p>
        </div>
      </div>
      <div class="actions-panel">
        <h3>Actions</h3>
        <div class="action-links">
          <a href="#/keys/${encodeURIComponent(key.id)}/sign" class="btn btn-primary">Sign Content</a>
          <a href="#/keys/${encodeURIComponent(key.id)}/verify" class="btn btn-secondary">Verify Content</a>
          <button class="btn btn-danger" id="destroy-btn">Destroy Key</button>
          ${actionsHtml}
        </div>
      </div>
    `;

    const destroyBtn = container.querySelector('#destroy-btn');
    destroyBtn?.addEventListener('click', () => {
      if (confirm(`Permanently destroy key "${key.id}"?`)) {
        this.destroyAndRedirect(container, key.id);
      }
    });
  }

  private async destroyAndRedirect(container: HTMLElement, keyId: string): Promise<void> {
    try {
      await this.api.destroyKey(keyId);
      window.location.hash = '#/keys';
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Unknown error';
      showError(container, `Destroy failed: ${msg}`);
    }
  }
}

export function createKeyDetail(): View {
  return new KeyDetailView();
}
