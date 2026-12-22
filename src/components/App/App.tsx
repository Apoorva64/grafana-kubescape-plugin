import React from 'react';
import { Route, Routes } from 'react-router-dom';
import { AppRootProps } from '@grafana/data';
import { LoadingPlaceholder } from '@grafana/ui';
import { ROUTES } from '../../constants';
const OverviewPage = React.lazy(() => import('../../pages/OverviewPage'));
const VulnerabilitiesPage = React.lazy(() => import('../../pages/VulnerabilitiesPage'));
const CompliancePage = React.lazy(() => import('../../pages/CompliancePage'));

function App(props: AppRootProps) {
  return (
    <React.Suspense fallback={<LoadingPlaceholder text="Loading Kubescape Security…" />}>
      <Routes>
        <Route path={ROUTES.Overview} element={<OverviewPage />} />
        <Route path={ROUTES.Vulnerabilities} element={<VulnerabilitiesPage />} />
        <Route path={ROUTES.Compliance} element={<CompliancePage />} />
        {/* Default page (including the app root) renders Overview. */}
        <Route path="*" element={<OverviewPage />} />
      </Routes>
    </React.Suspense>
  );
}

export default App;
