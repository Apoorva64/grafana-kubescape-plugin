import React from 'react';
import { Route, Routes } from 'react-router-dom';
import { AppRootProps } from '@grafana/data';
import { LoadingPlaceholder } from '@grafana/ui';
import { ROUTES } from '../../constants';
const VulnerabilitiesPage = React.lazy(() => import('../../pages/VulnerabilitiesPage'));
const CompliancePage = React.lazy(() => import('../../pages/CompliancePage'));

function App(props: AppRootProps) {
  return (
    <React.Suspense fallback={<LoadingPlaceholder text="Loading Kubescape Security…" />}>
      <Routes>
        <Route path={ROUTES.Vulnerabilities} element={<VulnerabilitiesPage />} />
        <Route path={ROUTES.Compliance} element={<CompliancePage />} />
        {/* Default page (including the app root) renders Vulnerabilities. */}
        <Route path="*" element={<VulnerabilitiesPage />} />
      </Routes>
    </React.Suspense>
  );
}

export default App;
