import { useState, type FormEvent } from 'react';
import { Link, useParams } from 'react-router-dom';
import { useApi } from '@api/ApiProvider';
import type { SignatureResponse } from '@api/kms';

export function KeySignPage() {
  const { keyId = '' } = useParams();
  const { client } = useApi();
  const [content, setContent] = useState('');
  const [signature, setSignature] = useState<SignatureResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [signing, setSigning] = useState(false);

  async function onSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setError(null);
    setSignature(null);
    setSigning(true);
    try {
      const result = await client.post<SignatureResponse>(`keys/${keyId}/sign`, {
        content,
      });
      setSignature(result);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Unknown error';
      setError(`Failed to sign: ${msg}`);
    } finally {
      setSigning(false);
    }
  }

  return (
    <div className="page">
      <h1>Sign Content — Key: {keyId}</h1>
      <form className="form-card" onSubmit={onSubmit}>
        <div className="form-group">
          <label htmlFor="content">Content to sign</label>
          <textarea
            id="content"
            name="content"
            required
            rows={8}
            value={content}
            onChange={(event) => setContent(event.target.value)}
            placeholder="Enter content to sign…"
          />
        </div>
        <div className="form-actions">
          <button type="submit" disabled={signing}>
            Sign
          </button>
        </div>
      </form>

      {signing && (
        <div className="status status-loading" role="status">
          Signing…
        </div>
      )}
      {error !== null && (
        <div className="status status-error" role="alert">
          {error}
        </div>
      )}
      {signature !== null && (
        <div className="result">
          <p>
            <strong>Signature:</strong> <code>{signature.signature}</code>
          </p>
          <p>
            <strong>Algorithm:</strong> {signature.algorithm}
          </p>
          <Link to={`/keys/${encodeURIComponent(keyId)}/verify`}>Verify content</Link>
        </div>
      )}
    </div>
  );
}
