import { useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { useApi } from '@api/ApiProvider';
import type { ProfileResponse } from '@api/x509';

export function ProfileAdmitPage() {
  const { x509 } = useApi();
  const [name, setName] = useState('');
  const [yaml, setYaml] = useState('');
  const [profile, setProfile] = useState<ProfileResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  function resetForm(): void {
    setName('');
    setYaml('');
    setProfile(null);
    setError(null);
  }

  async function onSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setError(null);
    setProfile(null);
    setSubmitting(true);
    try {
      const admitted = await x509.admitProfile({ name, yaml });
      setProfile(admitted);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Unknown error';
      setError(`Failed to admit profile: ${msg}`);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="page">
      <h1>Admit Certificate Profile</h1>
      <form className="form-card" onSubmit={onSubmit}>
        <div className="form-group">
          <label htmlFor="profile-name">Profile Name</label>
          <input
            id="profile-name"
            type="text"
            required
            value={name}
            onChange={(event) => setName(event.target.value)}
            placeholder="e.g. server-cert"
          />
        </div>
        <div className="form-group">
          <label htmlFor="profile-yaml">Profile YAML</label>
          <textarea
            id="profile-yaml"
            required
            rows={10}
            value={yaml}
            onChange={(event) => setYaml(event.target.value)}
            placeholder="Enter profile definition in YAML…"
          />
        </div>
        <div className="form-actions">
          <button type="submit" disabled={submitting}>
            Admit
          </button>
          <button type="reset" onClick={resetForm}>
            Reset
          </button>
        </div>
      </form>

      {submitting && (
        <div className="status status-loading" role="status">
          Admitting…
        </div>
      )}
      {error !== null && (
        <div className="status status-error" role="alert">
          {error}
        </div>
      )}
      {profile !== null && (
        <div className="result">
          <p>
            <strong>Profile ID:</strong> {profile.id}
          </p>
          <p>
            <strong>Name:</strong> {profile.name}
          </p>
          <p>
            <strong>Status:</strong> {profile.status}
          </p>
          <Link to="/profiles">View profiles</Link>
        </div>
      )}
    </div>
  );
}
