/**
 * Profile list view.
 *
 * Table of certificate profiles with ID, subject template, algorithms.
 * Link to admit new profile.
 */

import { X509Api, type ProfileResponse } from '@api/x509';
import { type View, showLoading, showError, showEmpty } from '../types';

export class ProfileListView implements View {
  private api = new X509Api();

  render(container: HTMLElement, _params?: Record<string, string>): void {
    showLoading(container);
    this.loadProfiles(container);
  }

  private async loadProfiles(container: HTMLElement): Promise<void> {
    try {
      const response = await this.api.listProfiles();
      const profiles = response.items ?? [];

      if (profiles.length === 0) {
        showEmpty(container, 'No certificate profiles found. Admit one to get started.');
        return;
      }

      this.renderTable(container, profiles);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Unknown error';
      showError(container, `Failed to load profiles: ${msg}`);
    }
  }

  private renderTable(container: HTMLElement, profiles: ProfileResponse[]): void {
    const rows = profiles
      .map(
        (p) => `
          <tr>
            <td><a href="#/profiles/${encodeURIComponent(p.id)}">${p.id}</a></td>
            <td class="mono-cell">${p.subjectTemplate}</td>
            <td>${p.algorithms.join(', ')}</td>
            <td>${p.validityDays ?? '—'}</td>
            <td><span class="status-badge status-${p.status}">${p.status}</span></td>
            <td>${new Date(p.createdAt).toLocaleDateString()}</td>
          </tr>`,
      )
      .join('');

    container.innerHTML = `
      <div class="page-header">
        <h1>Certificate Profiles (X.509)</h1>
        <a href="#/profiles/admit" class="btn btn-primary">Admit Profile</a>
      </div>
      <div class="table-container">
        <table class="data-table">
          <thead>
            <tr>
              <th>Profile ID</th>
              <th>Subject Template</th>
              <th>Algorithms</th>
              <th>Validity (days)</th>
              <th>Status</th>
              <th>Created</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    `;
  }
}

export function createProfileList(): View {
  return new ProfileListView();
}
