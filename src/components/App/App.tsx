import React from 'react';
import { Route, Routes } from 'react-router-dom';
import { AppRootProps } from '@grafana/data';
import { LoadingPlaceholder } from '@grafana/ui';
import { ROUTES } from '../../constants';
const OverviewPage = React.lazy(() => import('../../pages/OverviewPage'));
const CveDetailPage = React.lazy(() => import('../../pages/CveDetailPage'));
const ImageDetailPage = React.lazy(() => import('../../pages/ImageDetailPage'));
const WorkloadDetailPage = React.lazy(() => import('../../pages/WorkloadDetailPage'));
const NamespaceDetailPage = React.lazy(() => import('../../pages/NamespaceDetailPage'));
const DiagnosticDetailPage = React.lazy(() => import('../../pages/DiagnosticDetailPage'));
const PackageDetailPage = React.lazy(() => import('../../pages/PackageDetailPage'));
const VulnerabilitiesPage = React.lazy(() => import('../../pages/VulnerabilitiesPage'));
const ControlDetailPage = React.lazy(() => import('../../pages/ControlDetailPage'));
const ResourceDetailPage = React.lazy(() => import('../../pages/ResourceDetailPage'));
const EvaluationDetailPage = React.lazy(() => import('../../pages/EvaluationDetailPage'));
const ComplianceNamespaceDetailPage = React.lazy(() => import('../../pages/ComplianceNamespaceDetailPage'));
const CompliancePage = React.lazy(() => import('../../pages/CompliancePage'));
const SystemPage = React.lazy(() => import('../../pages/SystemPage'));

function App(props: AppRootProps) {
  return (
    <React.Suspense fallback={<LoadingPlaceholder text="Loading Kubescape Security…" />}>
      <Routes>
        <Route path={ROUTES.Overview} element={<OverviewPage />} />
        <Route path={ROUTES.Vulnerabilities} element={<VulnerabilitiesPage />} />
        <Route path={`${ROUTES.Vulnerabilities}/cves/:id`} element={<CveDetailPage />} />
        <Route path={`${ROUTES.Vulnerabilities}/packages/:id`} element={<PackageDetailPage />} />
        <Route path={`${ROUTES.Vulnerabilities}/images/:id`} element={<ImageDetailPage />} />
        <Route path={`${ROUTES.Vulnerabilities}/workloads/:id`} element={<WorkloadDetailPage />} />
        <Route path={`${ROUTES.Vulnerabilities}/namespaces/:name`} element={<NamespaceDetailPage />} />
        <Route path={`${ROUTES.Vulnerabilities}/diagnostics/:id`} element={<DiagnosticDetailPage />} />
        <Route path={ROUTES.Compliance} element={<CompliancePage />} />
        <Route path={`${ROUTES.Compliance}/controls/:id`} element={<ControlDetailPage />} />
        <Route path={`${ROUTES.Compliance}/resources/:id`} element={<ResourceDetailPage />} />
        <Route path={`${ROUTES.Compliance}/evaluations/:id`} element={<EvaluationDetailPage />} />
        <Route path={`${ROUTES.Compliance}/namespaces/:name`} element={<ComplianceNamespaceDetailPage />} />
        <Route path={ROUTES.System} element={<SystemPage />} />
        {/* Default page (including the app root) renders Overview. */}
        <Route path="*" element={<OverviewPage />} />
      </Routes>
    </React.Suspense>
  );
}

export default App;
