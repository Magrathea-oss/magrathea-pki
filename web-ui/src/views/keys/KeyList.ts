/**
 * Key list view.
 *
 * Table of keys with ID, algorithm, usage, created date.
 * Actions: view detail, destroy, sign, verify.
 * Link to generate new key.
 */

import { KmsApi, type KeyResponse } from '@api/kms';
import { type View, showLoading, showError, showEmpty } from '../types';

export class KeyListView implements View {
  private api = new KmsApi();

  render(container: HTMLElement, _params?: Record<string, string>): void {
    showLoading(container);
    this.loadKeys(container);
  }

  private async loadKeys(container: HTMLElement): Promise<void> {
    try {
      const response = await this.api.listKeys();
      const keys = response.items ?? [];

      if (keys.length === 0) {
        showEmpty(container, 'No keys found. Generate one to get started.');
        return;
      }

      this.renderTable(container, keys);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Unknown error';
      showError(container, `Failed to load keys: ${msg}`);
    }
  }

  private renderTable(container: HTMLElement, keys: KeyResponse[]): void {
    const rows = keys
      .map(
        (k) => `
          <tr>
            <td><a href="#/keys/${encodeURIComponent(k.id)}" class="key-id">${k.id}</a></td>
            <td>${k.algorithm}</td>
            <td>${k.usages?.join(', ') || '—'}</td>
            <td>${k.state}</td>
            <td>${new Date(k.created).toLocaleDateString()}</td>
            <td class="actions-cell">
              <a href="#/keys/${encodeURIComponent(k.id)}" class="btn btn-sm">View</a>
              <a href="#/keys/${encodeURIComponent(k.id)}/sign" class="btn btn-sm">Sign</a>
              <a href="#/keys/${encodeURIComponent(k.id)}/verify" class="btn btn-sm">Verify</a>
              <button class="btn btn-sm btn-danger" data-key-id="${k.id}" data-destroy>Destroy</button>
            </td>
          </tr>`,
      )
      .join('');

    container.innerHTML = `
      <div class="page-header">
        <h1>Keys (KMS)</h1>
        <a href="#/keys/generate" class="btn btn-primary">Generate Key</a>
      </div>
      <div class="table-container">
        <table class="data-table">
          <thead>
            <tr>
              <th>Key ID</th>
              <th>Algorithm</th>
              <th>Usages</th>
              <th>State</th>
              <th>Created</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    `;

    // Wire destroy buttons
    container.querySelectorAll('[data-destroy]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const keyId = (btn as HTMLButtonElement).dataset.keyId!;
        if (confirm(`Destroy key "${keyId}"? This cannot be undone.`)) {
          this.destroyKey(container, keyId);
        }
      });
    });
  }

  private async destroyKey(container: HTMLElement, keyId: string): Promise<void> {
    try {
      await this.api.destroyKey(keyId);
      this.loadKeys(container);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Unknown error';
      showError(container, `Failed to destroy key: ${msg}`);
    }
  }
}

export function createKeyList(): View {
  return new KeyListView();
}
