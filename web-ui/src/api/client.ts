/**
 * Base HTTP client with HATEOAS link following.
 *
 * All API calls go through `fetchApi` which resolves HAL-style `_links`
 * and exposes link relations for navigation.  This file contains the
 * transport layer only — no business logic.
 */

export interface HalResource {
  _links?: Record<string, HalLink | HalLink[]>;
  _embedded?: Record<string, unknown[]>;
}

export interface HalLink {
  href: string;
  templated?: boolean;
  type?: string;
}

export interface ApiClient {
  /** GET a resource by path (e.g. "/api/") */
  get<T extends HalResource>(path: string): Promise<T>;
  /** POST to a resource */
  post<T extends HalResource>(path: string, body: unknown): Promise<T>;
  /** PUT a resource */
  put<T extends HalResource>(path: string, body: unknown): Promise<T>;
  /** DELETE a resource */
  del(path: string): Promise<void>;
  /** Follow a named link relation from a HAL resource */
  follow<T extends HalResource>(resource: HalResource, rel: string): Promise<T>;
}

declare global {
  interface Window {
    /**
     * Runtime API base override. A same-origin path (`/api/`) for server-web, an absolute
     * endpoint for client-gui (remote server-api) or desktop-gui (local API).
     */
    __MAGRATHEA_API_BASE?: string;
  }
}

/** Default API base — overridable at runtime via `window.__MAGRATHEA_API_BASE`. */
function apiBase(): string {
  return window.__MAGRATHEA_API_BASE ?? '/api/';
}

/** A URL carrying its own scheme (`https:`, `http:`) or a protocol-relative reference. */
const ABSOLUTE_URL = /^(?:[a-z][a-z\d+\-.]*:|\/\/)/i;

/**
 * Join the configured base and an API path without rewriting URI separators.
 *
 * <p>Collapsing every `//` in the joined string — the previous behaviour — turned a configured
 * absolute endpoint into `https:/host/...`, which never reaches the endpoint the requirement
 * names (features/platform/web-interface.feature REQ-PLATFORM-WEB-INTERFACE-003 and -004). The
 * base's trailing slash is normalized once, and a caller-supplied `/api/...` prefix is removed so
 * the prefix is never doubled.</p>
 */
function joinUrl(base: string, path: string): string {
  const trimmedBase = base.replace(/\/+$/, '');
  const relative = path.replace(/^\/+/, '').replace(/^api\/+/, '');
  return relative.length > 0 ? `${trimmedBase}/${relative}` : `${trimmedBase}/`;
}

async function fetchApi<T extends HalResource>(
  method: string,
  path: string,
  body?: unknown,
): Promise<T> {
  const url = ABSOLUTE_URL.test(path) ? path : joinUrl(apiBase(), path);

  const response = await fetch(url, {
    method,
    headers: {
      Accept: 'application/hal+json',
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });

  if (!response.ok) {
    throw new ApiError(response.status, response.statusText, path);
  }

  if (method === 'DELETE') {
    return undefined as unknown as T;
  }

  return response.json() as Promise<T>;
}

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly statusText: string,
    public readonly path: string,
  ) {
    super(`API ${status} ${statusText} — ${path}`);
    this.name = 'ApiError';
  }
}

export function createClient(): ApiClient {
  const client: ApiClient = {
    get<T extends HalResource>(path: string): Promise<T> {
      return fetchApi<T>('GET', path);
    },
    post<T extends HalResource>(path: string, body: unknown): Promise<T> {
      return fetchApi<T>('POST', path, body);
    },
    put<T extends HalResource>(path: string, body: unknown): Promise<T> {
      return fetchApi<T>('PUT', path, body);
    },
    del(path: string): Promise<void> {
      return fetchApi<never>('DELETE', path);
    },
    async follow<T extends HalResource>(resource: HalResource, rel: string): Promise<T> {
      const links = resource._links?.[rel];
      if (!links) {
        throw new Error(`No HAL link for relation "${rel}"`);
      }
      const link = Array.isArray(links) ? links[0] : links;
      if (!link.href) {
        throw new Error(`HAL link "${rel}" has no href`);
      }
      // An href may be absolute (full endpoint) or a path-only reference such as
      // /api/kms/keys/<id>; fetchApi resolves either onto the configured base.
      return fetchApi<T>('GET', link.href);
    },
  };
  return client;
}
