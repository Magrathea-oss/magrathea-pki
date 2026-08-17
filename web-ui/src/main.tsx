import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { HashRouter } from 'react-router-dom';
import { ApiProvider } from '@api/ApiProvider';
import { AppShell } from '@app/AppShell';
import './styles/main.css';

const rootEl = document.getElementById('app');
if (rootEl === null) {
  throw new Error('Root element #app not found');
}

createRoot(rootEl).render(
  <StrictMode>
    <HashRouter>
      <ApiProvider>
        <AppShell />
      </ApiProvider>
    </HashRouter>
  </StrictMode>,
);
