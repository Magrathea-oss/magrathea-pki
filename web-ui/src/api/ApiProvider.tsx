/**
 * React context exposing the shared API client.
 *
 * The transport layer (`client.ts`, `kms.ts`, `x509.ts`) is preserved
 * unchanged; this file only wires the client into React context.
 */
import { createContext, useContext, useMemo, type ReactNode } from 'react';
import { createClient, type ApiClient } from './client';
import { KmsApi } from './kms';
import { X509Api } from './x509';

export interface ApiContextValue {
  client: ApiClient;
  kms: KmsApi;
  x509: X509Api;
}

const ApiContext = createContext<ApiContextValue | null>(null);

export function ApiProvider({ children }: { children: ReactNode }) {
  const value = useMemo<ApiContextValue>(() => {
    const client = createClient();
    return { client, kms: new KmsApi(client), x509: new X509Api(client) };
  }, []);

  return <ApiContext.Provider value={value}>{children}</ApiContext.Provider>;
}

export function useApi(): ApiContextValue {
  const value = useContext(ApiContext);
  if (value === null) {
    throw new Error('useApi must be used within an ApiProvider');
  }
  return value;
}
