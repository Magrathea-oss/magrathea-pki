import { NavLink } from 'react-router-dom';
import { AppRoutes } from './routes';

export function AppShell() {
  return (
    <div className="app-shell">
      <aside className="sidebar">
        <nav className="sidebar-nav" aria-label="Main navigation">
          <ul>
            <li>
              <NavLink to="/" end>
                Dashboard
              </NavLink>
            </li>
            <li>
              <NavLink to="/keys">Keys (KMS)</NavLink>
            </li>
            <li>
              <NavLink to="/keys/generate">Generate Key</NavLink>
            </li>
            <li>
              <NavLink to="/profiles">Profiles (X.509)</NavLink>
            </li>
            <li>
              <NavLink to="/profiles/admit">Admit Profile</NavLink>
            </li>
            <li>
              <NavLink to="/policies/evaluate">Evaluate Policy</NavLink>
            </li>
          </ul>
        </nav>
      </aside>
      <main className="main-content">
        <AppRoutes />
      </main>
    </div>
  );
}
