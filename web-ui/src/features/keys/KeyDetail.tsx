import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { useApi } from '@api/ApiProvider';
import type { KeyResponse } from '@api/kms';

export function KeyDetailPage() {
  const { keyId = '' } = useParams();
  const { client, kms } = useApi();
  const [key, setKey] = useState<KeyResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [destroyResult, setDestroyResult] = useState<string | null>(null);
  const [destroying, setDestroying] = useState(false);
  const [reload, setReload] = useState(0);

  function retry(): void {
    setError(null);
    setKey(null);
    setReload((n) => n + 1);
  }

  useEffect(() => {
    let cancelled = false;
    kms
      .getKey(keyId)
      .then((response) => {
        if (!cancelled) setKey(response);
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          const msg = err instanceof Error ? err.message : 'Unknown error';
          setError(`Failed to load key: ${msg}`);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [kms, keyId, reload]);

  async function destroyKey(): Promise<void> {
    if (!confirm('Destroy key permanently?')) return;
    setDestroying(true);
    setDestroyResult(null);
    try {
      await client.del(`keys/${keyId}`);
      setDestroyResult(`Key ${keyId} destroyed.`);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Unknown error';
      setDestroyResult(`Failed to destroy key: ${msg}`);
    } finally {
      setDestroying(false);
    }
  }

  if (error !== null) {
    return (
      <div className="page">
        <h1>Key Detail</h1>
        <div className="status status-error" role="status">
          {error}
        </div>
        <div className="actions">
          <button type="button" onClick={retry}>
            Retry
          </button>
        </div>
      </div>
    );
  }

  if (key === null) {
    return (
      <div className="page">
        <h1>Key Detail</h1>
        <div className="status status-loading" role="status">
          Loading…
        </div>
      </div>
    );
  }

  return (
    <div className="page">
      <h1>Key Detail</h1>
      <dl className="key-detail">
        <dt>Key ID</dt>
        <dd>{key.keyId}</dd>
        <dt>Algorithm</dt>
        <dd>{key.algorithm}</dd>
        <dt>State</dt>
        <dd>{key.state}</dd>
        <dt>Created</dt>
        <dd>{key.createdAt}</dd>
        {key.profileRevision != null && (
          <>
            <dt>Profile revision</dt>
            <dd>
              <code>{key.profileRevision}</code>
            </dd>
          </>
        )}
      </dl>
      <div className="actions">
        <Link to={`/keys/${encodeURIComponent(keyId)}/sign`}>Sign content</Link>
        <Link to={`/keys/${encodeURIComponent(keyId)}/verify`}>Verify content</Link>
        <button type="button" onClick={destroyKey} disabled={destroying}>
          Destroy key
        </button>
      </div>
      {destroyResult !== null && (
        <div className="result" role="status">
          {destroyResult}
        </div>
      )}
    </div>
  );
}
