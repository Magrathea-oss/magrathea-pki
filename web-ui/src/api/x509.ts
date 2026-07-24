/**
 * X.509 API client — typed access to the X.509 certificate bounded context.
 *
 * Manages certificate profiles and deployment-policy evaluation.
 * All responses are HAL resources with `_links` for HATEOAS navigation.
 */

import { createClient, type ApiClient, type HalResource } from './client';

/* ── Response types ── */

export interface ProfileResponse extends HalResource {
  id: string;
  subjectTemplate: string;
  algorithms: string[];
  validityDays?: number;
  status: string;
  createdAt: string;
}

export interface ProfileCollectionResponse extends HalResource {
  items: ProfileResponse[];
  total?: number;
}

export interface PolicyResponse extends HalResource {
  admitted: boolean;
  profileId: string;
  evaluation: string;
  warnings?: string[];
}

export class X509Api {
  private client: ApiClient;

  constructor(client?: ApiClient) {
    this.client = client ?? createClient();
  }

  /** GET /api/x509/profiles */
  listProfiles(): Promise<ProfileCollectionResponse> {
    return this.client.get<ProfileCollectionResponse>('profiles');
  }

  /** GET /api/x509/profiles/{profileId} */
  getProfile(profileId: string): Promise<ProfileResponse> {
    return this.client.get<ProfileResponse>(
      `profiles/${encodeURIComponent(profileId)}`,
    );
  }

  /** POST /api/x509/profiles — admit a new profile from YAML */
  admitProfile(yaml: string): Promise<ProfileResponse> {
    return this.client.post<ProfileResponse>('profiles', { yaml });
  }

  /** POST /api/x509/deployment-policies — evaluate a policy against a profile */
  evaluatePolicy(yaml: string, profileId: string): Promise<PolicyResponse> {
    return this.client.post<PolicyResponse>('deployment-policies', {
      yaml,
      profileId,
    });
  }
}
