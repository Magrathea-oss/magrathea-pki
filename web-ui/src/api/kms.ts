/**
 * KMS API client — typed access to the Key Management Service bounded context.
 *
 * All methods follow HATEOAS via the base client.  Responses are HAL resources
 * and consumers should navigate via `_links` rather than hard-coded paths.
 */

import { createClient, type ApiClient, type HalResource } from './client';

/* ── Request types ── */

export interface GenerateKeyRequest {
  type: string;
  algorithm: string;
  attributes?: Record<string, string>;
  usages?: string[];
  label?: string;
}

/* ── Response types ── */

export interface KeyResponse extends HalResource {
  id: string;
  type: string;
  algorithm: string;
  state: string;
  created: string;
  usages?: string[];
  label?: string;
}

export interface KeyCollectionResponse extends HalResource {
  items: KeyResponse[];
  total?: number;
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
    return this.client.get<KeyCollectionResponse>('keys');
  }

  /** GET /api/kms/keys/{keyId} */
  getKey(keyId: string): Promise<KeyResponse> {
    return this.client.get<KeyResponse>(`keys/${encodeURIComponent(keyId)}`);
  }

  /** POST /api/kms/keys */
  generateKey(request: GenerateKeyRequest): Promise<KeyResponse> {
    return this.client.post<KeyResponse>('keys', request);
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
