/**
 * Evaluate policy form view.
 *
 * Textarea for policy YAML, profile ID input, evaluation instant.
 * Calls evaluatePolicy API, shows admit/evaluation result.
 */

import { X509Api, type PolicyResponse } from '@api/x509';
import { type View, showLoading, showError } from '../types';

export class PolicyEvaluateView implements View {
  private api = new X509Api();

  render(container: HTMLElement, _params?: Record<string, string>): void {
    container.innerHTML = `
      <div class="page-header">
        <h1>Evaluate Deployment Policy</h1>
      </div>
      <form id="policy-evaluate-form" class="form-card">
        <div class="form-group">
          <label for="policy-profile-id">Profile ID</label>
          <input type="text" id="policy-profile-id" placeholder="e.g. server-cert" required />
        </div>
        <div class="form-group">
          <label for="policy-yaml">Policy YAML</label>
          <textarea id="policy-yaml" rows="12" placeholder="Enter deployment policy in YAML…" spellcheck="false"></textarea>
        </div>
        <div class="form-hint">
          Define constraints, allowed algorithms, validity rules, and subject patterns.
        </div>
        <div class="form-actions">
          <button type="submit" class="btn btn-primary">Evaluate</button>
          <button type="reset" class="btn btn-secondary">Clear</button>
        </div>
      </form>
      <div id="evaluate-result"></div>
    `;

    const form = container.querySelector('#policy-evaluate-form') as HTMLFormElement;
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      this.submitEvaluate(container);
    });
  }

  private async submitEvaluate(container: HTMLElement): Promise<void> {
    const yaml = (container.querySelector('#policy-yaml') as HTMLTextAreaElement).value;
    const profileId = (container.querySelector('#policy-profile-id') as HTMLInputElement).value;

    if (!yaml.trim()) {
      showError(container.querySelector('#evaluate-result')!, 'Policy YAML cannot be empty');
      return;
    }
    if (!profileId.trim()) {
      showError(container.querySelector('#evaluate-result')!, 'Profile ID is required');
      return;
    }

    showLoading(document.getElementById('evaluate-result')!);

    try {
      const response = await this.api.evaluatePolicy(yaml, profileId);
      this.showResult(container, response);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Unknown error';
      showError(document.getElementById('evaluate-result')!, msg);
    }
  }

  private showResult(container: HTMLElement, response: PolicyResponse): void {
    const resultEl = container.querySelector('#evaluate-result')!;
    const admitted = response.admitted;

    resultEl.innerHTML = `
      <div class="card result-card">
        <h3>Policy Evaluation Result</h3>
        <div class="policy-details">
          <p>
            <strong>Admitted:</strong>
            <span class="status-badge status-${admitted ? 'success' : 'error'}">
              ${admitted ? 'Yes' : 'No'}
            </span>
          </p>
          <p><strong>Profile ID:</strong> ${response.profileId}</p>
        </div>
        <div class="form-group">
          <label>Evaluation Output</label>
          <pre class="mono-result">${response.evaluation}</pre>
        </div>
        ${response.warnings && response.warnings.length > 0
          ? `
            <div class="warning-panel">
              <h4>Warnings</h4>
              <ul>
                ${response.warnings.map((w) => `<li>${w}</li>`).join('')}
              </ul>
            </div>`
          : ''}
      </div>
    `;
  }
}

export function createPolicyEvaluate(): View {
  return new PolicyEvaluateView();
}
