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
  name: string;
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

export interface PolicyEvaluationResponse extends HalResource {
  decision: string;
  profileId: string;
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
  admitProfile(request: { name: string; yaml: string }): Promise<ProfileResponse> {
    return this.client.post<ProfileResponse>('profiles', request);
  }

  /** POST /api/x509/deployment-policies — evaluate a policy against a profile */
  evaluatePolicy(request: {
    profileId: string;
    yaml: string;
  }): Promise<PolicyEvaluationResponse> {
    return this.client.post<PolicyEvaluationResponse>('deployment-policies', request);
  }
}
