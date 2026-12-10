import { useEffect, useRef, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import {
  auditPath, certificatesPath, download, identity, message, request, signIn,
} from './api';
import type { AuditEntry, Certificate, CertificateReceipt, Page, Revocation, Session } from './api';
import orbit from './magrathea-orbit.svg';
import './console.css';

type View = 'Certificates' | 'Issue certificate' | 'Audit log';
const reasons = [
  ['KEY_COMPROMISE', 'Key compromise'],
  ['CA_COMPROMISE', 'CA compromise'],
  ['AFFILIATION_CHANGED', 'Affiliation changed'],
  ['SUPERSEDED', 'Superseded'],
  ['CESSATION_OF_OPERATION', 'Cessation of operation'],
  ['CERTIFICATE_HOLD', 'Certificate hold'],
  ['PRIVILEGE_WITHDRAWN', 'Privilege withdrawn'],
  ['AA_COMPROMISE', 'AA compromise'],
  ['UNSPECIFIED', 'Unspecified'],
];
const dates = new Intl.DateTimeFormat('en-GB', {
  dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC',
});

function date(value: string) {
  return `${dates.format(new Date(value))} UTC`;
}

function App() {
  const [session, setSession] = useState<Session>();
  return (
    <>
      <a className="skip" href="#workspace">Skip to content</a>
      <header className="global-bar">
        <div className="axis global-bar-inner">
          <span className="brand"><img src={orbit} alt="" /> Magrathea <span>PKI</span></span>
          {session && (
            <div className="account">
              <span className="actor" title={session.actor}>{session.actor}</span>
              <button type="button" className="sign-out" onClick={() => setSession(undefined)}>Sign out</button>
            </div>
          )}
        </div>
      </header>
      {session ? <Workspace session={session} /> : <SignIn onSignedIn={setSession} />}
    </>
  );
}

function Context({ children }: { children?: ReactNode }) {
  return <div className="context-bar"><div className="axis breadcrumb">
    <strong>Private CA</strong>{children}
  </div></div>;
}

function SignIn({ onSignedIn }: { onSignedIn: (session: Session) => void }) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = new FormData(form);
    setPending(true);
    setError('');
    try {
      onSignedIn(await signIn(String(values.get('username')), String(values.get('password'))));
      form.reset();
    } catch (failure) {
      setError(message(failure));
    } finally {
      setPending(false);
    }
  }

  return (
    <>
      <Context />
      <main className="axis workspace" id="workspace">
        <section className="panel sign-in-panel" aria-labelledby="sign-in-title">
          <h1 id="sign-in-title">Sign in to the private CA</h1>
          <form onSubmit={submit}>
            <label htmlFor="ca-username">Username</label>
            <input id="ca-username" name="username" autoComplete="username" required maxLength={256} pattern="[^:]+" />
            <label htmlFor="ca-password">Password</label>
            <input id="ca-password" name="password" type="password" autoComplete="current-password" required />
            <button type="submit" className="primary" disabled={pending}>{pending ? 'Signing in…' : 'Sign in'}</button>
          </form>
          {error && <ErrorMessage>{error}</ErrorMessage>}
        </section>
      </main>
    </>
  );
}

function usePage<T>(path: string | undefined, session: Session, revision: number) {
  const [result, setResult] = useState<{ path: string; revision: number; page?: Page<T>; error?: string }>();
  useEffect(() => {
    if (!path) return;
    const controller = new AbortController();
    async function read(currentPath: string) {
      try {
        const response = await request(currentPath, session.authorization, { signal: controller.signal });
        const page: Page<T> = await response.json();
        if (!controller.signal.aborted) setResult({ path: currentPath, revision, page });
      } catch (failure) {
        if (!controller.signal.aborted) setResult({ path: currentPath, revision, error: message(failure) });
      }
    }
    void read(path);
    return () => controller.abort();
  }, [path, revision, session]);
  return result?.path === path && result?.revision === revision ? result : undefined;
}

function Workspace({ session }: { session: Session }) {
  const [view, setView] = useState<View>('Certificates');
  const [certificatePage, setCertificatePage] = useState(certificatesPath);
  const [auditPage, setAuditPage] = useState(auditPath);
  const [revision, setRevision] = useState(0);
  const [selected, setSelected] = useState<CertificateReceipt>();
  const [recentRevocation, setRecentRevocation] = useState<{ key: string; value: Revocation }>();
  const [confirming, setConfirming] = useState(false);
  const [working, setWorking] = useState(false);
  const [feedback, setFeedback] = useState<{ error: boolean; text: string }>();
  const action = useRef<AbortController | null>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const certificateResult = usePage<Certificate>(
    view === 'Certificates' ? certificatePage : undefined, session, revision,
  );
  const auditResult = usePage<AuditEntry>(view === 'Audit log' ? auditPage : undefined, session, revision);
  const certificates = certificateResult?.page?._embedded.certificates ?? [];
  const selectedKey = selected && identity(selected);
  const details = certificates.find((certificate) => identity(certificate) === selectedKey);
  const revocation = details?.revocation ?? (recentRevocation?.key === selectedKey ? recentRevocation?.value : undefined);

  useEffect(() => () => action.current?.abort(), []);
  useEffect(() => heading.current?.focus(), [view]);

  const views: View[] = session.operator ? ['Certificates', 'Issue certificate', 'Audit log'] : ['Certificates'];

  function refresh() {
    setRevision((value) => value + 1);
  }

  function navigate(next: View) {
    if (view === next) return;
    setFeedback(undefined);
    setConfirming(false);
    setView(next);
  }

  async function run(task: (signal: AbortSignal) => Promise<void>) {
    if (action.current) return;
    const controller = new AbortController();
    action.current = controller;
    setWorking(true);
    setFeedback(undefined);
    try {
      await task(controller.signal);
    } catch (failure) {
      if (!controller.signal.aborted) setFeedback({ error: true, text: message(failure) });
    } finally {
      action.current = null;
      if (!controller.signal.aborted) setWorking(false);
    }
  }

  function enroll(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const csr = new FormData(event.currentTarget).get('csr');
    if (!(csr instanceof File) || csr.size === 0) {
      setFeedback({ error: true, text: 'Choose a PKCS#10 CSR file.' });
      return;
    }
    void run(async (signal) => {
      const response = await request(certificatesPath, session.authorization, {
        method: 'POST', headers: { 'Content-Type': 'application/pkcs10' }, body: csr, signal,
      });
      const receipt: CertificateReceipt = await response.json();
      setSelected(receipt);
      setCertificatePage(certificatesPath);
      setView('Certificates');
      refresh();
      setFeedback({ error: false, text: `Certificate ${receipt.serial} issued.` });
    });
  }

  function revoke(event: FormEvent<HTMLFormElement>, certificate: CertificateReceipt) {
    event.preventDefault();
    const reason = new FormData(event.currentTarget).get('reason');
    void run(async (signal) => {
      const response = await request(certificate._links.revoke.href, session.authorization, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ reason }), signal,
      });
      setRecentRevocation({ key: identity(certificate), value: await response.json() });
      setConfirming(false);
      refresh();
      setFeedback({ error: false, text: `Certificate ${certificate.serial} revoked.` });
    });
  }

  function select(certificate: Certificate) {
    setConfirming(false);
    setFeedback(undefined);
    setSelected(certificate);
    requestAnimationFrame(() => document.getElementById('certificate-details-heading')?.focus());
  }

  function pageTo(setPath: (path: string) => void, path: string) {
    setSelected(undefined);
    setConfirming(false);
    setFeedback(undefined);
    setPath(path);
  }

  return (
    <>
      <Context><span aria-hidden="true">/</span><span>{view}</span></Context>
      <main className="axis workspace" id="workspace">
        <nav className="workspace-nav" aria-label="Private CA">
          {views.map((item) => (
            <button type="button" key={item} aria-current={item === view ? 'page' : undefined}
              disabled={working} onClick={() => navigate(item)}>{item}</button>
          ))}
        </nav>
        <div className="section-heading">
          <h1 ref={heading} tabIndex={-1}>{view}</h1>
          {view !== 'Issue certificate' &&
            <button type="button" onClick={refresh} disabled={working}>Refresh</button>}
        </div>
        {feedback && (feedback.error ? <ErrorMessage>{feedback.text}</ErrorMessage> :
          <p className="notice success" role="status">{feedback.text}</p>)}
        {view === 'Certificates' && (
          <>
            {selected && (
              <section className="panel details" id="certificate-details" aria-labelledby="certificate-details-heading">
                <div className="section-heading">
                  <h2 id="certificate-details-heading" tabIndex={-1}>Certificate {selected.serial}</h2>
                  <button type="button" disabled={working} onClick={() => {
                    setSelected(undefined);
                    setConfirming(false);
                    setFeedback(undefined);
                    heading.current?.focus();
                  }}>Close details</button>
                </div>
                <dl>
                  {details && <><dt>Subject</dt><dd>{details.subject}</dd></>}
                  <dt>Issuer ID</dt><dd className="code">{selected.issuerId}</dd>
                  <dt>Profile</dt><dd className="code">{selected.certificateProfileId}</dd>
                  {details && <>
                    <dt>Valid from</dt><dd>{date(details.validFrom)}</dd>
                    <dt>Valid until</dt><dd>{date(details.validUntil)}</dd>
                  </>}
                  {revocation && <><dt>Revoked</dt><dd>{date(revocation.revokedAt)} · {reasonLabel(revocation.reason)}</dd></>}
                </dl>
                <div className="actions">
                  <button type="button" disabled={working} onClick={() => void run((signal) =>
                    download(selected._links['certificate-chain'].href, `certificate-${selected.serial}-chain.pem`, session, signal)
                  )}>Download chain</button>
                  <button type="button" disabled={working} onClick={() => void run((signal) =>
                    download(selected._links.crl.href, `issuer-${selected.issuerId}.crl`, session, signal)
                  )}>Download CRL</button>
                  {session.operator && !revocation && !confirming &&
                    <button type="button" className="danger" disabled={working} onClick={() => setConfirming(true)}>Revoke certificate</button>}
                </div>
                {confirming && !revocation && (
                  <form className="revoke-form" onSubmit={(event) => revoke(event, selected)}>
                    <h3>Revoke certificate {selected.serial}</h3>
                    <p>The CA will publish this revocation in the issuer’s signed CRL.</p>
                    <label htmlFor="reason">Revocation reason</label>
                    <select id="reason" name="reason" defaultValue="KEY_COMPROMISE">
                      {reasons.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
                    </select>
                    <div className="actions">
                      <button type="submit" className="danger" disabled={working}>Confirm revocation</button>
                      <button type="button" disabled={working} onClick={() => setConfirming(false)}>Cancel</button>
                    </div>
                  </form>
                )}
              </section>
            )}
            <ReadState result={certificateResult} empty={certificates.length === 0} emptyText="No certificates have been issued.">
              <div className="panel listing">
                <ul aria-label="Issued certificates">
                  {certificates.map((certificate) => (
                    <li key={identity(certificate)}>
                      <button type="button" className="record" onClick={() => select(certificate)} disabled={working}
                        aria-expanded={identity(certificate) === selectedKey} aria-controls={identity(certificate) === selectedKey ? 'certificate-details' : undefined}>
                        <span className="record-main"><strong>{certificate.subject || 'Unnamed subject'}</strong>
                          <span className="record-meta">Serial <span className="code">{certificate.serial}</span> · {certificate.certificateProfileId}</span>
                        </span>
                        <span className="record-date">Expires {date(certificate.validUntil)}</span>
                        <span className={certificate.revocation ? 'badge revoked' : 'badge'}>{status(certificate)}</span>
                      </button>
                    </li>
                  ))}
                </ul>
                <Pager page={certificateResult?.page} path={certificatePage} disabled={working}
                  onPage={(path) => pageTo(setCertificatePage, path)} />
              </div>
            </ReadState>
          </>
        )}
        {view === 'Issue certificate' && (
          <section className="panel issue">
            <form onSubmit={enroll}>
              <label htmlFor="csr">PKCS#10 certificate signing request</label>
              <p id="csr-description">Upload a PEM or DER CSR. The CA applies its configured YAML profile.</p>
              <input id="csr" name="csr" type="file" required aria-describedby="csr-description" />
              <button type="submit" className="primary" disabled={working}>{working ? 'Submitting…' : 'Submit CSR'}</button>
            </form>
          </section>
        )}
        {view === 'Audit log' && (
          <ReadState result={auditResult} empty={(auditResult?.page?._embedded.entries?.length ?? 0) === 0}
            emptyText="No certificate operations have been recorded.">
            <section className="panel listing" aria-label="Certificate operations">
              <ul>
                {auditResult?.page?._embedded.entries.map((entry) => (
                  <li className="audit-record" key={`${identity(entry)}/${entry.operation}`}>
                    <span className="record-main"><strong>{entry.operation === 'ISSUED' ? 'Certificate issued' : 'Certificate revoked'}</strong>
                      <span className="record-meta">Serial <span className="code">{entry.serial}</span> · {entry.actor}</span>
                      <span className="record-meta code">{entry.issuerId}</span>
                    </span>
                    <time className="record-date" dateTime={entry.occurredAt}>{date(entry.occurredAt)}</time>
                  </li>
                ))}
              </ul>
              <Pager page={auditResult?.page} path={auditPage} disabled={working}
                onPage={(path) => pageTo(setAuditPage, path)} />
            </section>
          </ReadState>
        )}
      </main>
    </>
  );
}

function ErrorMessage({ children }: { children: ReactNode }) {
  return <p className="notice error" role="alert">{children}</p>;
}

function ReadState({ result, empty, emptyText, children }: {
  result?: { error?: string }; empty: boolean; emptyText: string; children: ReactNode;
}) {
  if (!result) return <p className="panel empty" role="status">Loading…</p>;
  if (result.error) return <ErrorMessage>{result.error}</ErrorMessage>;
  return empty ? <p className="panel empty">{emptyText}</p> : children;
}

function Pager({ page, path, disabled, onPage }: {
  page?: Page<unknown>; path: string; disabled: boolean; onPage: (path: string) => void;
}) {
  if (!page) return null;
  const first = page._links.first.href;
  const next = page._links.next?.href;
  if (first === path && !next) return null;
  return <div className="pagination">
    {first !== path && <button type="button" disabled={disabled} onClick={() => onPage(first)}>Newest</button>}
    {next && <button type="button" disabled={disabled} onClick={() => onPage(next)}>Older</button>}
  </div>;
}

function status(certificate: Certificate) {
  if (certificate.revocation) return 'Revoked';
  const now = Date.now();
  if (Date.parse(certificate.validUntil) <= now) return 'Expired';
  if (Date.parse(certificate.validFrom) > now) return 'Not yet valid';
  return 'Issued';
}

function reasonLabel(reason: string) {
  return reasons.find(([value]) => value === reason)?.[1] ?? reason.replaceAll('_', ' ').toLowerCase();
}

createRoot(document.getElementById('root')!).render(<App />);
