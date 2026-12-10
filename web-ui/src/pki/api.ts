export const certificatesPath = '/api/staging/v1/certificates';
export const sessionPath = '/api/staging/v1/console/session';
export const auditPath = '/api/staging/v1/console/audit';

type Link = { href: string };
export type Identity = { issuerId: string; serial: string };
export type Revocation = { reason: string; revokedAt: string };
export type CertificateReceipt = Identity & {
  certificateProfileId: string;
  _links: { 'certificate-chain': Link; crl: Link; revoke: Link };
};
export type Certificate = CertificateReceipt & {
  subject: string;
  validFrom: string;
  validUntil: string;
  revocation?: Revocation;
};
export type AuditEntry = Identity & { operation: 'ISSUED' | 'REVOKED'; actor: string; occurredAt: string };
export type Session = { actor: string; operator: boolean; authorization: string };
export type Page<T> = {
  _embedded: Record<string, T[]>;
  _links: { first: Link; next?: Link };
};

export class RequestFailure extends Error {
  constructor(public readonly status: number) {
    super({
      400: 'The CA rejected the request. Check the CSR or revocation reason and try again.',
      401: 'Sign-in failed. Check your username and password.',
      403: 'Your account does not have permission for this action.',
      404: 'The certificate or issuer is unavailable.',
      409: 'The certificate state has changed. Refresh the list before trying again.',
      413: 'The CSR exceeds the upload limit.',
      503: 'The CA is temporarily unavailable.',
    }[status] ?? `The CA returned HTTP ${status}.`);
  }
}

export function message(error: unknown) {
  return error instanceof RequestFailure ? error.message : 'The console could not reach the CA.';
}

export function identity(certificate: Identity) {
  return `${certificate.issuerId}/${certificate.serial}`;
}

export async function request(path: string, authorization: string, init?: RequestInit) {
  const url = new URL(path, window.location.origin);
  if (url.origin !== window.location.origin || !url.pathname.startsWith('/api/staging/v1/')) {
    throw new Error('Invalid CA resource link');
  }

  const headers = new Headers(init?.headers);
  headers.set('Authorization', authorization);
  const response = await fetch(url, {
    ...init,
    headers,
    mode: 'same-origin',
    credentials: 'omit',
    cache: 'no-store',
    redirect: 'error',
  });
  if (!response.ok) throw new RequestFailure(response.status);
  return response;
}

export async function signIn(username: string, password: string): Promise<Session> {
  const bytes = new TextEncoder().encode(`${username}:${password}`);
  const authorization = `Basic ${btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(''))}`;
  const response = await request(sessionPath, authorization);
  const account: Omit<Session, 'authorization'> = await response.json();
  return { ...account, authorization };
}

export async function download(path: string, name: string, session: Session, signal: AbortSignal) {
  const response = await request(path, session.authorization, { signal });
  const url = URL.createObjectURL(await response.blob());
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
