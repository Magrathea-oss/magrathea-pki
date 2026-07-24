/**
 * Admit profile form view.
 *
 * Textarea for YAML input.  Calls admitProfile API.
 * Shows result with profile ID and HATEOAS links.
 */

import { X509Api, type ProfileResponse } from '@api/x509';
import { type View, showLoading, showError } from '../types';

export class ProfileAdmitView implements View {
  private api = new X509Api();

  render(container: HTMLElement, _params?: Record<string, string>): void {
    container.innerHTML = `
      <div class="page-header">
        <h1>Admit Certificate Profile</h1>
        <a href="#/profiles" class="btn btn-secondary">Back to Profiles</a>
      </div>
      <form id="profile-admit-form" class="form-card">
        <div class="form-group">
          <label for="profile-yaml">Profile YAML</label>
          <textarea id="profile-yaml" rows="12" placeholder="Enter certificate profile definition in YAML…" spellcheck="false"></textarea>
        </div>
        <div class="form-hint">
          Define subject template, algorithms, validity, and constraints.
        </div>
        <div class="form-actions">
          <button type="submit" class="btn btn-primary">Admit</button>
          <button type="reset" class="btn btn-secondary">Clear</button>
        </div>
      </form>
      <div id="admit-result"></div>
    `;

    const form = container.querySelector('#profile-admit-form') as HTMLFormElement;
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      this.submitAdmit(container);
    });
  }

  private async submitAdmit(container: HTMLElement): Promise<void> {
    const yaml = (container.querySelector('#profile-yaml') as HTMLTextAreaElement).value;
    if (!yaml.trim()) {
      showError(container.querySelector('#admit-result')!, 'YAML content cannot be empty');
      return;
    }

    showLoading(document.getElementById('admit-result')!);

    try {
      const profile = await this.api.admitProfile(yaml);
      this.showResult(container, profile);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Unknown error';
      showError(document.getElementById('admit-result')!, msg);
    }
  }

  private showResult(container: HTMLElement, profile: ProfileResponse): void {
    const resultEl = container.querySelector('#admit-result')!;
    const links = profile._links ?? {};

    const linksHtml = Object.entries(links)
      .map(([rel, link]) => {
        const href = Array.isArray(link) ? link[0].href : link.href;
        return `<a href="${href}" class="btn btn-sm">${rel}</a>`;
      })
      .join('');

    resultEl.innerHTML = `
      <div class="card result-card">
        <h3>Profile Admitted</h3>
        <div class="profile-details">
          <p><strong>Profile ID:</strong> <a href="#/profiles/${encodeURIComponent(profile.id)}">${profile.id}</a></p>
          <p><strong>Subject Template:</strong> <code>${profile.subjectTemplate}</code></p>
          <p><strong>Algorithms:</strong> ${profile.algorithms.join(', ')}</p>
          ${profile.validityDays ? `<p><strong>Validity:</strong> ${profile.validityDays} days</p>` : ''}
          <p><strong>Status:</strong> <span class="status-badge status-${profile.status}">${profile.status}</span></p>
          <p><strong>Created:</strong> ${new Date(profile.createdAt).toLocaleString()}</p>
        </div>
        ${linksHtml ? `<div class="result-links">${linksHtml}</div>` : ''}
      </div>
    `;
  }
}

export function createProfileAdmit(): View {
  return new ProfileAdmitView();
}
