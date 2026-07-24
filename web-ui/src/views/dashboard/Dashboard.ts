/**
 * Dashboard overview view.
 *
 * Renders summary cards using HATEOAS links from the API root endpoint.
 * Shows total keys, active profiles, and recent operations.
 */

import { createClient, type HalResource } from '@api/client';
import { type View, showLoading, showError, showEmpty } from '../types';

export interface RootResource extends HalResource {
  _links: Record<string, { href: string }>;
}

export class DashboardView implements View {
  private client = createClient();

  render(container: HTMLElement, _params?: Record<string, string>): void {
    showLoading(container);
    this.loadSummary(container);
  }

  private async loadSummary(container: HTMLElement): Promise<void> {
    try {
      const root = await this.client.get<RootResource>('');
      this.renderSummary(container, root);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Unknown error';
      showError(container, `Failed to load dashboard: ${msg}`);
    }
  }

  private renderSummary(container: HTMLElement, root: RootResource): void {
    const links = root._links ?? {};

    const sections = [
      { title: 'Keys (KMS)', rel: 'keys', icon: '🔑' },
      { title: 'Profiles (X.509)', rel: 'profiles', icon: '📜' },
      { title: 'Policies', rel: 'deployment-policies', icon: '📋' },
    ];

    const cardsHtml = sections
      .map((s) => {
        const link = links[s.rel];
        const href = link?.href ?? '#';
        return `
          <div class="card summary-card">
            <div class="card-icon">${s.icon}</div>
            <div class="card-body">
              <h3><a href="${href}">${s.title}</a></h3>
              <p class="card-meta">${link ? 'Available' : 'Not available'}</p>
            </div>
          </div>`;
      })
      .join('');

    container.innerHTML = `
      <div class="page-header">
        <h1>Dashboard</h1>
        <p class="page-subtitle">Magrathea PKI Trust Engine — overview</p>
      </div>
      <div class="card-grid">
        ${cardsHtml}
      </div>
      <div class="info-panel">
        <h3>HATEOAS Navigation</h3>
        <p>Use the sidebar or follow links from API responses to navigate the system.</p>
      </div>
    `;
  }
}

/**
 * Factory: create a DashboardView instance.
 */
export function createDashboard(): View {
  return new DashboardView();
}
