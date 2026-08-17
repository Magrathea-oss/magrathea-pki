import { useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { useApi } from '@api/ApiProvider';
import type { GenerateKeyRequest, KeyResponse } from '@api/kms';

const keyTypes = ['asymmetric', 'symmetric'] as const;
const algorithms = ['RSA-2048', 'EC-P256', 'AES-256'] as const;
const usageOptions = ['sign', 'verify', 'encrypt', 'decrypt'] as const;

export function KeyGeneratePage() {
  const { client } = useApi();
  const [type, setType] = useState<string>(keyTypes[0]);
  const [algorithm, setAlgorithm] = useState<string>(algorithms[0]);
  const [label, setLabel] = useState('');
  const [usages, setUsages] = useState<string[]>([]);
  const [key, setKey] = useState<KeyResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  function toggleUsage(usage: string): void {
    setUsages((prev) =>
      prev.includes(usage) ? prev.filter((u) => u !== usage) : [...prev, usage],
    );
  }

  function resetForm(): void {
    setType(keyTypes[0]);
    setAlgorithm(algorithms[0]);
    setLabel('');
    setUsages([]);
    setKey(null);
    setError(null);
  }

  async function onSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setError(null);
    setKey(null);
    setSubmitting(true);
    try {
      const request: GenerateKeyRequest = {
        type,
        algorithm,
        label: label.trim() === '' ? undefined : label.trim(),
        usages,
      };
      const generated = await client.post<KeyResponse>('keys', request);
      setKey(generated);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Unknown error';
      setError(`Failed to generate key: ${msg}`);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="page">
      <h1>Generate Key</h1>
      <form className="form-card" onSubmit={onSubmit}>
        <div className="form-group">
          <label htmlFor="key-type">Key Type</label>
          <select id="key-type" value={type} onChange={(event) => setType(event.target.value)}>
            {keyTypes.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>
        </div>
        <div className="form-group">
          <label htmlFor="algorithm">Algorithm</label>
          <select id="algorithm" value={algorithm} onChange={(event) => setAlgorithm(event.target.value)}>
            {algorithms.map((a) => (
              <option key={a} value={a}>
                {a}
              </option>
            ))}
          </select>
        </div>
        <div className="form-group">
          <label htmlFor="label">Label (optional)</label>
          <input
            id="label"
            type="text"
            value={label}
            onChange={(event) => setLabel(event.target.value)}
            placeholder="e.g. my-signing-key"
          />
        </div>
        <fieldset className="form-group">
          <legend>Usages</legend>
          {usageOptions.map((usage) => (
            <label key={usage}>
              <input
                type="checkbox"
                checked={usages.includes(usage)}
                onChange={() => toggleUsage(usage)}
              />
              {usage}
            </label>
          ))}
        </fieldset>
        <div className="form-actions">
          <button type="submit" disabled={submitting}>
            Generate
          </button>
          <button type="reset" onClick={resetForm}>
            Reset
          </button>
        </div>
      </form>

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
        <div className="result">
          <p>
            <strong>Key ID:</strong> {key.id}
          </p>
          <p>
            <strong>Algorithm:</strong> {key.algorithm}
          </p>
          <p>
            <strong>State:</strong> {key.state}
          </p>
          <Link to={`/keys/${encodeURIComponent(key.id)}`}>View key</Link>
        </div>
      )}
    </div>
  );
}
