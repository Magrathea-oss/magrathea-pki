import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { ApiProvider } from '../api/ApiProvider';
import { AppShell } from './AppShell';

describe('AppShell', () => {
  beforeAll(() => {
    // Views fetch on mount; keep data pending during this navigation smoke test.
    vi.stubGlobal('fetch', vi.fn(() => new Promise(() => {})));
  });

  afterAll(() => {
    vi.unstubAllGlobals();
  });

  it('renders the main navigation links', () => {
    render(
      <MemoryRouter initialEntries={['/']}>
        <ApiProvider>
          <AppShell />
        </ApiProvider>
      </MemoryRouter>,
    );

    const nav = screen.getByRole('navigation', { name: 'Main navigation' });
    expect(nav).toBeInTheDocument();

    const labels = screen.getAllByRole('link').map((link) => link.textContent);
    expect(labels).toContain('Dashboard');
    expect(labels).toContain('Keys (KMS)');
    expect(labels).toContain('Generate Key');
    expect(labels).toContain('Profiles (X.509)');
    expect(labels).toContain('Admit Profile');
    expect(labels).toContain('Evaluate Policy');
  });
});
