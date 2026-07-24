/**
 * Generate key form view.
 *
 * Form with algorithm select, usages checkboxes, label input.
 * Calls generateKey API, shows result with HATEOAS links.
 */

import { KmsApi, type KeyResponse } from '@api/kms';
import { type View, showLoading, showError } from '../types';

const ALGORITHMS = ['RSA-2048', 'RSA-4096', 'EC-P256', 'EC-P384', 'EC-P521'];
const USAGES = ['sign', 'verify', 'encrypt', 'decrypt', 'wrap', 'unwrap'];
const KEY_TYPES = ['asymmetric', 'symmetric'];

export class KeyGenerateView implements View {
  private api = new KmsApi();

  render(container: HTMLElement, _params?: Record<string, string>): void {
    container.innerHTML = `
      <div class="page-header">
        <h1>Generate Key</h1>
        <a href="#/keys" class="btn btn-secondary">Back to Keys</a>
      </div>
      <form id="key-generate-form" class="form-card">
        <div class="form-group">
          <label for="key-type">Key Type</label>
          <select id="key-type" required>
            ${KEY_TYPES.map((t) => `<option value="${t}">${t}</option>`).join('')}
          </select>
        </div>

        <div class="form-group">
          <label for="algorithm">Algorithm</label>
          <select id="algorithm" required>
            ${ALGORITHMS.map((a) => `<option value="${a}">${a}</option>`).join('')}
          </select>
        </div>

        <div class="form-group">
          <label for="label">Label (optional)</label>
          <input type="text" id="label" placeholder="e.g. my-signing-key" />
        </div>

        <fieldset class="form-group">
          <legend>Usages</legend>
          <div class="checkbox-group">
            ${USAGES.map(
              (u) => `
                <label class="checkbox-label">
                  <input type="checkbox" name="usages" value="${u}" /> ${u}
                </label>`,
            ).join('')}
          </div>
        </fieldset>

        <div class="form-actions">
          <button type="submit" class="btn btn-primary">Generate</button>
          <button type="reset" class="btn btn-secondary">Reset</button>
        </div>
      </form>
      <div id="generate-result"></div>
    `;

    const form = container.querySelector('#key-generate-form') as HTMLFormElement;
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      this.submitForm(container);
    });
  }

  private async submitForm(container: HTMLElement): Promise<void> {
    const type = (container.querySelector('#key-type') as HTMLSelectElement).value;
    const algorithm = (container.querySelector('#algorithm') as HTMLSelectElement).value;
    const label = (container.querySelector('#label') as HTMLInputElement).value;
    const checkedUsages = Array.from(
      container.querySelectorAll('input[name="usages"]:checked'),
    ).map((cb) => (cb as HTMLInputElement).value);

    showLoading(document.getElementById('generate-result')!);

    try {
      const key = await this.api.generateKey({
        type,
        algorithm,
        label: label || undefined,
        usages: checkedUsages.length > 0 ? checkedUsages : undefined,
      });
      this.showResult(container, key);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Unknown error';
      showError(document.getElementById('generate-result')!, msg);
    }
  }

  private showResult(container: HTMLElement, key: KeyResponse): void {
    const resultEl = container.querySelector('#generate-result')!;
    resultEl.innerHTML = `
      <div class="card result-card">
        <h3>Key Generated</h3>
        <div class="key-details">
          <p><strong>ID:</strong> <a href="#/keys/${encodeURIComponent(key.id)}">${key.id}</a></p>
          <p><strong>Algorithm:</strong> ${key.algorithm}</p>
          <p><strong>State:</strong> ${key.state}</p>
          ${key.label ? `<p><strong>Label:</strong> ${key.label}</p>` : ''}
          ${key.usages ? `<p><strong>Usages:</strong> ${key.usages.join(', ')}</p>` : ''}
          <p><strong>Created:</strong> ${new Date(key.created).toLocaleString()}</p>
        </div>
        <div class="result-links">
          ${key._links
            ? Object.entries(key._links)
                .map(
                  ([rel, link]) =>
                    `<a href="${Array.isArray(link) ? link[0].href : link.href}" class="btn btn-sm">${rel}</a>`,
                )
                .join('')
            : ''}
        </div>
      </div>
    `;
  }
}

export function createKeyGenerate(): View {
  return new KeyGenerateView();
}
