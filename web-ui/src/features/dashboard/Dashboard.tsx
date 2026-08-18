import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { useApi } from '@api/ApiProvider';
import type { HalResource } from '@api/client';

type RootResource = HalResource;

const sections = [
  { title: 'Keys (KMS)', rel: 'keys', to: '/keys', countLabel: 'keys' },
  { title: 'Profiles (X.509)', rel: 'profiles', to: '/profiles', countLabel: 'profiles' },
  { title: 'Policies', rel: 'deployment-policies', to: '/policies/evaluate', countLabel: 'policies' },
] as const;

export function DashboardPage() {
  const { client } = useApi();
  const [root, setRoot] = useState<RootResource | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [reload, setReload] = useState(0);

  function retry(): void {
    setError(null);
    setRoot(null);
    setReload((n) => n + 1);
  }

  useEffect(() => {
    let cancelled = false;
    client
      .get<RootResource>('')
      .then((resource) => {
        if (!cancelled) setRoot(resource);
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          const msg = err instanceof Error ? err.message : 'Unknown error';
          setError(`Failed to load dashboard: ${msg}`);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [client, reload]);

  if (error !== null) {
    return (
      <div className="page" role="region" aria-label="PKI overview">
        <h1>Dashboard</h1>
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

  if (root === null) {
    return (
      <div className="page" role="region" aria-label="PKI overview">
        <h1>Dashboard</h1>
        <div className="status status-loading" role="status">
          Loading…
        </div>
      </div>
    );
  }

  return (
    <div className="page" role="region" aria-label="PKI overview">
      <h1>Dashboard</h1>
      {sections.map((section) => {
        const link = root._links?.[section.rel];
        const count = Array.isArray(link) ? link.length : link ? 1 : 0;
        return (
          <section className="card" key={section.rel}>
            <h2>{section.title}</h2>
            <p>
              {count} {section.countLabel}
            </p>
            <Link to={section.to}>View</Link>
          </section>
        );
      })}
    </div>
  );
}
