import React, { Suspense, lazy } from 'react';
import { AppPlugin } from '@grafana/data';
import { config } from '@grafana/runtime';
import { LoadingPlaceholder } from '@grafana/ui';
import { apiClient } from './api/client';
import type { AppConfigProps } from './components/AppConfig/AppConfig';

const App = lazy(() => import('./components/App/App'));
const LazyAppConfig = lazy(() => import('./components/AppConfig/AppConfig'));

const AppConfig = (props: AppConfigProps) => (
  <Suspense fallback={<LoadingPlaceholder text="" />}>
    <LazyAppConfig {...props} />
  </Suspense>
);

// Bind the in-memory response cache to the current Grafana session scope.
// Authorization changes therefore cannot reuse cached report responses.
function resolveSessionScope(): string {
  try {
    const user = config.bootData?.user;
    if (!user) {
      return 'anonymous';
    }
    return [config.namespace || 'default', user.orgId, user.uid || user.login, user.orgRole || ''].join('|');
  } catch {
    return 'anonymous';
  }
}

apiClient.setSessionScope(resolveSessionScope());

export const plugin = new AppPlugin<{}>().setRootPage(App).addConfigPage({
  title: 'Configuration',
  icon: 'cog',
  body: AppConfig,
  id: 'configuration',
});
