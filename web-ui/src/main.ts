/**
 * Magrathea PKI Trust Engine — shared web UI entry point.
 *
 * Used by:
 *   - server-web   (served as static files from Spring Boot)
 *   - client-gui   (Tauri desktop, remote API)
 *   - desktop-gui  (Tauri desktop, local API)
 */

import { Layout } from '@components/Layout';
import { NavBar } from '@components/NavBar';
import { Router } from './router';
import { createDashboard } from './views/dashboard/Dashboard';
import { createKeyList } from './views/keys/KeyList';
import { createKeyGenerate } from './views/keys/KeyGenerate';
import { createKeyDetail } from './views/keys/KeyDetail';
import { createKeySign } from './views/keys/KeySign';
import { createProfileList } from './views/profiles/ProfileList';
import { createProfileAdmit } from './views/profiles/ProfileAdmit';
import { createPolicyEvaluate } from './views/policies/PolicyEvaluate';
import type { View } from './views/types';

/* ── Global main content element reference ── */

let mainContent: HTMLElement | null = null;

export function getMainContent(): HTMLElement {
  if (!mainContent) throw new Error('main-content not yet initialized');
  return mainContent;
}

/* ── Route-to-view wiring ── */

function registerViews(): void {
  const views: Array<{ pattern: string; factory: () => View }> = [
    { pattern: '/', factory: createDashboard },
    { pattern: '/keys', factory: createKeyList },
    { pattern: '/keys/generate', factory: createKeyGenerate },
    { pattern: '/keys/:keyId', factory: createKeyDetail },
    { pattern: '/keys/:keyId/sign', factory: createKeySign },
    { pattern: '/profiles', factory: createProfileList },
    { pattern: '/profiles/admit', factory: createProfileAdmit },
    { pattern: '/policies/evaluate', factory: createPolicyEvaluate },
  ];

  for (const { pattern, factory } of views) {
    Router.register(pattern, (_params: Record<string, string>) => {
      const container = getMainContent();
      // Clear previous view
      container.innerHTML = '';
      const view = factory();
      view.render(container, _params);
    });
  }
}

/* ── Bootstrap ── */

function init(): void {
  const appRoot = document.getElementById('app');
  if (!appRoot) {
    console.error('[magrathea-web-ui] #app element not found');
    return;
  }

  const nav = NavBar();
  const layout = Layout({ nav });
  appRoot.appendChild(layout);

  // Store main content reference for views
  mainContent = appRoot.querySelector('.main-content') as HTMLElement;

  registerViews();
  Router.init();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', init);
} else {
  init();
}
