/**
 * KMS API client — typed access to the Key Management Service bounded context.
 *
 * All methods follow HATEOAS via the base client.  Responses are HAL resources
 * and consumers should navigate via `_links` rather than hard-coded paths.
 */

import { createClient, type ApiClient, type HalResource } from './client';

/* ── Request types ── */

export interface GenerateKeyRequest {
  profileRevision: string;
  label?: string;
}

export interface KeyBaseProfile {
  profileRevision: string;
  algorithm: string;
  usages: string[];
}

export interface KeyBaseProfileCollection extends HalResource {
  _embedded?: { 'key-base-profiles'?: KeyBaseProfile[] } & HalResource['_embedded'];
}

export interface KeyResponse extends HalResource {
  keyId: string;
  algorithm: string;
  state: string;
  createdAt: string;
  usages: string[];
  label: string;
  profileRevision?: string | null;
}

export interface KeyCollectionResponse extends HalResource {
  keys: KeyResponse[];
}

export interface SignatureResponse extends HalResource {
  signature: string;
  algorithm: string;
  keyId: string;
}

export interface VerificationResponse extends HalResource {
  valid: boolean;
  keyId: string;
  algorithm: string;
}

export class KmsApi {
  private client: ApiClient;

  constructor(client?: ApiClient) {
    this.client = client ?? createClient();
  }

  /** GET /api/kms/keys */
  listKeys(): Promise<KeyCollectionResponse> {
    return this.client.get<KeyCollectionResponse>('kms/keys');
  }

  /** GET /api/kms/keys/{keyId} */
  getKey(keyId: string): Promise<KeyResponse> {
    return this.client.get<KeyResponse>(`kms/keys/${encodeURIComponent(keyId)}`);
  }

  listKeyBaseProfiles(): Promise<KeyBaseProfileCollection> {
    return this.client.get<KeyBaseProfileCollection>('kms/key-base-profiles');
  }

  async generateKey(
    catalog: KeyBaseProfileCollection,
    request: GenerateKeyRequest,
  ): Promise<KeyResponse> {
    const links = catalog._links?.generate;
    const link = Array.isArray(links) ? links[0] : links;
    if (!link?.href) throw new Error('Key generation link is unavailable');
    return this.client.post<KeyResponse>(link.href, request);
  }

  /** DELETE /api/kms/keys/{keyId} */
  destroyKey(keyId: string): Promise<void> {
    return this.client.del(`keys/${encodeURIComponent(keyId)}`);
  }

  /** POST /api/kms/keys/{keyId}/sign */
  signContent(keyId: string, content: string): Promise<SignatureResponse> {
    return this.client.post<SignatureResponse>(`keys/${encodeURIComponent(keyId)}/sign`, {
      content,
    });
  }

  /** POST /api/kms/keys/{keyId}/verify */
  verifyContent(keyId: string, content: string, signature: string): Promise<VerificationResponse> {
    return this.client.post<VerificationResponse>(`keys/${encodeURIComponent(keyId)}/verify`, {
      content,
      signature,
    });
  }
}
