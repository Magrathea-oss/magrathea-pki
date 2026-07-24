/**
 * Sign content form view.
 *
 * Textarea for content, algorithm select.
 * Shows signature result as base64.
 */

import { KmsApi, type SignatureResponse } from '@api/kms';
import { type View, showLoading, showError } from '../types';

export class KeySignView implements View {
  private api = new KmsApi();
  private keyId: string = '';

  render(container: HTMLElement, params?: Record<string, string>): void {
    this.keyId = params?.keyId ?? '';
    if (!this.keyId) {
      showError(container, 'Missing key ID');
      return;
    }

    container.innerHTML = `
      <div class="page-header">
        <h1>Sign Content — Key: ${this.keyId}</h1>
        <a href="#/keys/${encodeURIComponent(this.keyId)}" class="btn btn-secondary">Back to Key</a>
      </div>
      <form id="key-sign-form" class="form-card">
        <div class="form-group">
          <label for="sign-content">Content to sign</label>
          <textarea id="sign-content" rows="8" placeholder="Enter content to sign (text or base64)…"></textarea>
        </div>
        <div class="form-actions">
          <button type="submit" class="btn btn-primary">Sign</button>
        </div>
      </form>
      <div id="sign-result"></div>
    `;

    const form = container.querySelector('#key-sign-form') as HTMLFormElement;
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      this.signContent(container);
    });
  }

  private async signContent(container: HTMLElement): Promise<void> {
    const content = (container.querySelector('#sign-content') as HTMLTextAreaElement).value;
    if (!content.trim()) {
      showError(container.querySelector('#sign-result')!, 'Content cannot be empty');
      return;
    }

    showLoading(document.getElementById('sign-result')!);

    try {
      const response = await this.api.signContent(this.keyId, content);
      this.showResult(container, response);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Unknown error';
      showError(document.getElementById('sign-result')!, msg);
    }
  }

  private showResult(container: HTMLElement, response: SignatureResponse): void {
    const resultEl = container.querySelector('#sign-result')!;
    resultEl.innerHTML = `
      <div class="card result-card">
        <h3>Signature Result</h3>
        <div class="signature-display">
          <p><strong>Algorithm:</strong> ${response.algorithm}</p>
          <p><strong>Key ID:</strong> ${response.keyId}</p>
          <div class="form-group">
            <label>Signature (Base64)</label>
            <textarea rows="4" readonly class="mono-result">${response.signature}</textarea>
          </div>
        </div>
        <div class="result-links">
          <a href="#/keys/${encodeURIComponent(this.keyId)}/verify" class="btn btn-sm">Verify Content</a>
        </div>
      </div>
    `;
  }
}

export function createKeySign(): View {
  return new KeySignView();
}
