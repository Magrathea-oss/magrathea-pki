import { useState, type FormEvent } from 'react';
import { useApi } from '@api/ApiProvider';
import type { PolicyEvaluationResponse } from '@api/x509';

export function PolicyEvaluatePage() {
  const { x509 } = useApi();
  const [profileId, setProfileId] = useState('');
  const [yaml, setYaml] = useState('');
  const [evaluation, setEvaluation] = useState<PolicyEvaluationResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [evaluating, setEvaluating] = useState(false);

  function resetForm(): void {
    setProfileId('');
    setYaml('');
    setEvaluation(null);
    setError(null);
  }

  async function onSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setError(null);
    setEvaluation(null);
    setEvaluating(true);
    try {
      const result = await x509.evaluatePolicy({ profileId, yaml });
      setEvaluation(result);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Unknown error';
      setError(`Failed to evaluate policy: ${msg}`);
    } finally {
      setEvaluating(false);
    }
  }

  return (
    <div className="page">
      <h1>Evaluate Deployment Policy</h1>
      <form className="form-card" onSubmit={onSubmit}>
        <div className="form-group">
          <label htmlFor="profile-id">Profile ID</label>
          <input
            id="profile-id"
            type="text"
            required
            value={profileId}
            onChange={(event) => setProfileId(event.target.value)}
            placeholder="e.g. server-cert"
          />
        </div>
        <div className="form-group">
          <label htmlFor="policy-yaml">Policy YAML</label>
          <textarea
            id="policy-yaml"
            required
            rows={10}
            value={yaml}
            onChange={(event) => setYaml(event.target.value)}
            placeholder="Enter deployment policy in YAML…"
          />
        </div>
        <div className="form-actions">
          <button type="submit" disabled={evaluating}>
            Evaluate
          </button>
          <button type="reset" onClick={resetForm}>
            Reset
          </button>
        </div>
      </form>

      {evaluating && (
        <div className="status status-loading" role="status">
          Evaluating…
        </div>
      )}
      {error !== null && (
        <div className="status status-error" role="alert">
          {error}
        </div>
      )}
      {evaluation !== null && (
        <div className="result">
          <p>
            <strong>Decision:</strong> {evaluation.decision}
          </p>
          {evaluation.warnings !== undefined && evaluation.warnings.length > 0 ? (
            <ul className="warnings">
              {evaluation.warnings.map((warning, index) => (
                <li key={index}>{warning}</li>
              ))}
            </ul>
          ) : (
            <p className="ok">No warnings</p>
          )}
        </div>
      )}
    </div>
  );
}
