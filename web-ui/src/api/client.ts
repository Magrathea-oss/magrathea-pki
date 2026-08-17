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

/** Default API base — overridable at runtime via window.__MAGRATHEA_API_BASE */
function apiBase(): string {
  return (window as any).__MAGRATHEA_API_BASE ?? '/api/';
}

async function fetchApi<T extends HalResource>(
  method: string,
  path: string,
  body?: unknown,
): Promise<T> {
  const url = `${apiBase()}${path.replace(/^\/?api\/?/g, '')}`.replace(/\/+/g, '/');

  const response = await fetch(url, {
    method,
    headers: {
      'Accept': 'application/hal+json',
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
      // href may be absolute — strip base if needed
      const path = link.href.replace(apiBase(), '');
      return fetchApi<T>('GET', path);
    },
  };
  return client;
}
