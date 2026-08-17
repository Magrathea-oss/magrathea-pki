import { Route, Routes } from 'react-router-dom';
import { DashboardPage } from '@features/dashboard/Dashboard';
import { KeyListPage } from '@features/keys/KeyList';
import { KeyGeneratePage } from '@features/keys/KeyGenerate';
import { KeyDetailPage } from '@features/keys/KeyDetail';
import { KeySignPage } from '@features/keys/KeySign';
import { ProfileListPage } from '@features/profiles/ProfileList';
import { ProfileAdmitPage } from '@features/profiles/ProfileAdmit';
import { PolicyEvaluatePage } from '@features/policies/PolicyEvaluate';
import { UnknownRoutePage } from '@features/UnknownRoute';

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/" element={<DashboardPage />} />
      <Route path="/keys" element={<KeyListPage />} />
      <Route path="/keys/generate" element={<KeyGeneratePage />} />
      <Route path="/keys/:keyId" element={<KeyDetailPage />} />
      <Route path="/keys/:keyId/sign" element={<KeySignPage />} />
      <Route path="/profiles" element={<ProfileListPage />} />
      <Route path="/profiles/admit" element={<ProfileAdmitPage />} />
      <Route path="/policies/evaluate" element={<PolicyEvaluatePage />} />
      <Route path="*" element={<UnknownRoutePage />} />
    </Routes>
  );
}
