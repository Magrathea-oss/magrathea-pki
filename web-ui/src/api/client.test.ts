/**
 * API base resolution for the shared web interface.
 *
 * Requirement traceability: `features/platform/web-interface.feature`
 * - `@req-platform-web-interface-002` "Serve the SPA from server-web": the SPA resolves its API
 *   base to the server-web API (default same-origin `/api/`).
 * - `@req-platform-web-interface-003` "Resolve the remote API base from client-gui": the SPA
 *   resolves its API base to the configured remote server-api endpoint.
 * - `@req-platform-web-interface-004` "Resolve the local API base from desktop-gui": the SPA
 *   resolves its API base to the local-api endpoint.
 *
 * A configured endpoint is an absolute URL (`https://server.example.test/api/`,
 * `http://127.0.0.1:1420/api`). Any normalization that collapses the `//` of the URI scheme turns
 * `https://…` into `https:/…`, which never reaches the configured endpoint and violates the
 * "resolves its API base to the configured … endpoint" assertions.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createClient, type HalResource } from './client';

type BaseOverride = { __MAGRATHEA_API_BASE?: string };

function setBase(base: string | undefined): void {
  const w = window as unknown as BaseOverride;
  if (base === undefined) {
    delete w.__MAGRATHEA_API_BASE;
  } else {
    w.__MAGRATHEA_API_BASE = base;
  }
}

function captureFetch(payload: unknown = {}): string[] {
  const urls: string[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL) => {
      urls.push(String(input));
      return {
        ok: true,
        status: 200,
        statusText: 'OK',
        json: async () => payload,
      } as Response;
    }),
  );
  return urls;
}

describe('API base resolution', () => {
  let urls: string[];

  beforeEach(() => {
    urls = captureFetch();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    setBase(undefined);
  });

  describe('server-web default base (REQ-PLATFORM-WEB-INTERFACE-002)', () => {
    it('requests the collection under the same-origin default base', async () => {
      await createClient().get<HalResource>('keys');
      expect(urls[0]).toBe('/api/keys');
    });

    it('does not double the /api prefix when a caller passes an absolute route', async () => {
      await createClient().get<HalResource>('/api/kms/keys');
      expect(urls[0]).toBe('/api/kms/keys');
    });

    it('accepts a leading slash on the relative path', async () => {
      await createClient().get<HalResource>('/keys');
      expect(urls[0]).toBe('/api/keys');
    });
  });

  describe('configured absolute base (REQ-PLATFORM-WEB-INTERFACE-003, -004)', () => {
    it('keeps the scheme separator of a trailing-slash remote endpoint', async () => {
      setBase('https://server.example.test/api/');
      await createClient().get<HalResource>('keys');
      expect(urls[0]).toBe('https://server.example.test/api/keys');
    });

    it('adds exactly one separator when the configured base has no trailing slash', async () => {
      setBase('http://127.0.0.1:1420/api');
      await createClient().get<HalResource>('keys');
      expect(urls[0]).toBe('http://127.0.0.1:1420/api/keys');
    });

    it('preserves the scheme when a nested path is requested', async () => {
      setBase('https://server.example.test/api/');
      await createClient().get<HalResource>('keys/abc123');
      expect(urls[0]).toBe('https://server.example.test/api/keys/abc123');
    });

    it('does not double the /api prefix under an absolute base', async () => {
      setBase('https://server.example.test/api/');
      await createClient().get<HalResource>('/api/kms/keys');
      expect(urls[0]).toBe('https://server.example.test/api/kms/keys');
    });
  });

  describe('HATEOAS link following', () => {
    it('follows a path-only href onto the configured base', async () => {
      setBase('https://server.example.test/api/');
      const resource: HalResource = {
        _links: { self: [{ href: '/api/kms/keys/abc123' }] },
      };
      await createClient().follow(resource, 'self');
      expect(urls[0]).toBe('https://server.example.test/api/kms/keys/abc123');
    });

    it('follows an absolute href verbatim without mangling its scheme', async () => {
      setBase('https://server.example.test/api/');
      const resource: HalResource = {
        _links: { self: [{ href: 'https://server.example.test/api/kms/keys/abc123' }] },
      };
      await createClient().follow(resource, 'self');
      expect(urls[0]).toBe('https://server.example.test/api/kms/keys/abc123');
    });
  });
});
