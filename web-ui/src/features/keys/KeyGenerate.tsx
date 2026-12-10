import { useEffect, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { useApi } from '@api/ApiProvider';
import type { KeyBaseProfileCollection, KeyResponse } from '@api/kms';

export function KeyGeneratePage() {
  const { kms } = useApi();
  const [catalog, setCatalog] = useState<KeyBaseProfileCollection | null>(null);
  const [catalogError, setCatalogError] = useState<string | null>(null);
  const [loadAttempt, setLoadAttempt] = useState(0);
  const [revision, setRevision] = useState('');
  const [label, setLabel] = useState('');
  const [key, setKey] = useState<KeyResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const profiles = catalog?._embedded?.['key-base-profiles'] ?? [];
  const selected = profiles.find((profile) => profile.profileRevision === revision);

  useEffect(() => {
    let cancelled = false;
    kms.listKeyBaseProfiles().then(
      (available) => {
        if (!cancelled) setCatalog(available);
      },
      (failure: unknown) => {
        if (!cancelled) {
          const message = failure instanceof Error ? failure.message : 'Unknown error';
          setCatalogError(`Failed to load base profiles: ${message}`);
        }
      },
    );
    return () => {
      cancelled = true;
    };
  }, [kms, loadAttempt]);

  async function onSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (catalog === null || selected === undefined || submitting) return;
    setError(null);
    setKey(null);
    setSubmitting(true);
    try {
      setKey(
        await kms.generateKey(catalog, {
          profileRevision: selected.profileRevision,
          label: label.trim() || undefined,
        }),
      );
    } catch (failure: unknown) {
      const message = failure instanceof Error ? failure.message : 'Unknown error';
      setError(`Failed to generate key: ${message}`);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="page">
      <h1>Generate Key</h1>
      {catalogError !== null && (
        <>
          <div className="status status-error" role="alert">
            {catalogError}
          </div>
          <button
            type="button"
            onClick={() => {
              setCatalogError(null);
              setLoadAttempt((attempt) => attempt + 1);
            }}
          >
            Retry
          </button>
        </>
      )}
      {catalog === null && catalogError === null && (
        <div className="status status-loading" role="status">
          Loading base profiles…
        </div>
      )}
      {catalog !== null && profiles.length === 0 && (
        <div className="status status-empty" role="status">
          No base profiles are available.
        </div>
      )}
      {profiles.length > 0 && (
        <form className="form-card" onSubmit={onSubmit}>
          <div className="form-group">
            <label htmlFor="base-profile">Base profile</label>
            <select
              id="base-profile"
              value={revision}
              disabled={submitting}
              required
              onChange={(event) => {
                setRevision(event.target.value);
                setError(null);
                setKey(null);
              }}
            >
              <option value="">Select a base profile</option>
              {profiles.map((profile) => (
                <option key={profile.profileRevision} value={profile.profileRevision}>
                  {profile.algorithm} · {profile.usages.join(', ')} ·{' '}
                  {profile.profileRevision.slice(7, 19)}
                </option>
              ))}
            </select>
          </div>
          {selected !== undefined && (
            <dl className="key-detail" aria-label="Selected base profile">
              <dt>Algorithm</dt>
              <dd>{selected.algorithm}</dd>
              <dt>Allowed uses</dt>
              <dd>{selected.usages.join(', ')}</dd>
              <dt>Profile revision</dt>
              <dd>
                <code>{selected.profileRevision}</code>
              </dd>
            </dl>
          )}
          <div className="form-group">
            <label htmlFor="key-label">Label (optional)</label>
            <input
              id="key-label"
              type="text"
              value={label}
              disabled={submitting}
              onChange={(event) => setLabel(event.target.value)}
            />
          </div>
          <div className="form-actions">
            <button type="submit" disabled={selected === undefined || submitting}>
              Generate
            </button>
          </div>
        </form>
      )}

      {submitting && (
        <div className="status status-loading" role="status">
          Generating…
        </div>
      )}
      {error !== null && (
        <div className="status status-error" role="alert">
          {error}
        </div>
      )}
      {key !== null && (
        <div className="result" role="status" aria-label="Generated key">
          <dl className="key-detail">
            <dt>Key ID</dt>
            <dd>{key.keyId}</dd>
            <dt>State</dt>
            <dd>{key.state}</dd>
            <dt>Profile revision</dt>
            <dd>
              <code>{key.profileRevision}</code>
            </dd>
          </dl>
          <Link to={`/keys/${encodeURIComponent(key.keyId)}`}>View key</Link>
        </div>
      )}
    </div>
  );
}
