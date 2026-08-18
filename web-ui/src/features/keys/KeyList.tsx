import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { useApi } from '@api/ApiProvider';
import type { KeyCollectionResponse, KeyResponse } from '@api/kms';

export function KeyListPage() {
  const { client } = useApi();
  const [keys, setKeys] = useState<KeyResponse[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [reload, setReload] = useState(0);

  function retry(): void {
    setError(null);
    setKeys(null);
    setReload((n) => n + 1);
  }

  useEffect(() => {
    let cancelled = false;
    client
      .get<KeyCollectionResponse>('keys')
      .then((response) => {
        if (!cancelled) setKeys(response.items);
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          const msg = err instanceof Error ? err.message : 'Unknown error';
          setError(`Failed to load keys: ${msg}`);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [client, reload]);

  async function destroyKey(keyId: string): Promise<void> {
    if (!confirm('Destroy key permanently?')) return;
    setActionError(null);
    try {
      await client.del(`keys/${keyId}`);
      setKeys((prev) => (prev === null ? prev : prev.filter((key) => key.id !== keyId)));
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Unknown error';
      setActionError(`Failed to destroy key: ${msg}`);
    }
  }

  if (error !== null) {
    return (
      <div className="page">
        <h1>Keys</h1>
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

  if (keys === null) {
    return (
      <div className="page">
        <h1>Keys</h1>
        <div className="status status-loading" role="status">
          Loading…
        </div>
      </div>
    );
  }

  if (keys.length === 0) {
    return (
      <div className="page">
        <h1>Keys</h1>
        <div className="status status-empty" role="status">
          No keys found
        </div>
        <div className="actions">
          <Link to="/keys/generate">Generate a key</Link>
        </div>
      </div>
    );
  }

  return (
    <div className="page">
      <h1>Keys</h1>
      {actionError !== null && (
        <div className="status status-error" role="status">
          {actionError}
        </div>
      )}
      <table className="data-table">
        <thead>
          <tr>
            <th>Key ID</th>
            <th>Algorithm</th>
            <th>State</th>
            <th>Created</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          {keys.map((key) => (
            <tr key={key.id}>
              <td>{key.id}</td>
              <td>{key.algorithm}</td>
              <td>{key.state}</td>
              <td>{key.created}</td>
              <td>
                <Link to={`/keys/${encodeURIComponent(key.id)}`}>View</Link>
                <Link to={`/keys/${encodeURIComponent(key.id)}/sign`}>Sign</Link>
                <Link to={`/keys/${encodeURIComponent(key.id)}/verify`}>Verify</Link>
                <button type="button" onClick={() => destroyKey(key.id)}>
                  Destroy
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="actions">
        <Link to="/keys/generate">Generate Key</Link>
      </div>
    </div>
  );
}
