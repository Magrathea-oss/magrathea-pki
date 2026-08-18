import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { useApi } from '@api/ApiProvider';
import type { ProfileResponse, ProfileCollectionResponse } from '@api/x509';

export function ProfileListPage() {
  const { client } = useApi();
  const [profiles, setProfiles] = useState<ProfileResponse[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [reload, setReload] = useState(0);

  function retry(): void {
    setError(null);
    setProfiles(null);
    setReload((n) => n + 1);
  }

  useEffect(() => {
    let cancelled = false;
    client
      .get<ProfileCollectionResponse>('profiles')
      .then((response) => {
        if (!cancelled) setProfiles(response.items);
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          const msg = err instanceof Error ? err.message : 'Unknown error';
          setError(`Failed to load profiles: ${msg}`);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [client, reload]);

  if (error !== null) {
    return (
      <div className="page">
        <h1>Profiles (X.509)</h1>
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

  if (profiles === null) {
    return (
      <div className="page">
        <h1>Profiles (X.509)</h1>
        <div className="status status-loading" role="status">
          Loading…
        </div>
      </div>
    );
  }

  if (profiles.length === 0) {
    return (
      <div className="page">
        <h1>Profiles (X.509)</h1>
        <div className="status status-empty" role="status">
          No profiles found
        </div>
        <div className="actions">
          <Link to="/profiles/admit">Admit a profile</Link>
        </div>
      </div>
    );
  }

  return (
    <div className="page">
      <h1>Profiles (X.509)</h1>
      <table className="data-table">
        <thead>
          <tr>
            <th>Profile ID</th>
            <th>Status</th>
            <th>Created</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          {profiles.map((profile) => (
            <tr key={profile.id}>
              <td>{profile.id}</td>
              <td>{profile.status}</td>
              <td>{profile.createdAt}</td>
              <td>
                <Link to={`/profiles/${encodeURIComponent(profile.id)}`}>View</Link>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="actions">
        <Link to="/profiles/admit">Admit Profile</Link>
      </div>
    </div>
  );
}
