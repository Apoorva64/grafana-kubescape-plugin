import { GrafanaTheme2 } from '@grafana/data';
import { Severity } from '../../api/types';

export function getSeverityColor(theme: GrafanaTheme2, severity: Severity | string): string {
  switch (severity.toLowerCase()) {
    case 'critical':
      return theme.colors.error.main;
    case 'high':
      return theme.colors.warning.main;
    case 'medium':
      return theme.colors.info.main;
    case 'low':
      return theme.colors.success.main;
    case 'negligible':
      return theme.colors.text.secondary;
    case 'unknown':
    default:
      return theme.colors.text.disabled;
  }
}

export function getSeverityBackground(theme: GrafanaTheme2, severity: Severity | string): string {
  switch (severity.toLowerCase()) {
    case 'critical':
      return theme.colors.error.transparent;
    case 'high':
      return theme.colors.warning.transparent;
    case 'medium':
      return theme.colors.info.transparent;
    case 'low':
      return theme.colors.success.transparent;
    case 'negligible':
    case 'unknown':
    default:
      return theme.colors.background.secondary;
  }
}

export function getSeverityBorder(theme: GrafanaTheme2, severity: Severity | string): string {
  switch (severity.toLowerCase()) {
    case 'critical':
      return theme.colors.error.border;
    case 'high':
      return theme.colors.warning.border;
    case 'medium':
      return theme.colors.info.border;
    case 'low':
      return theme.colors.success.border;
    case 'negligible':
    case 'unknown':
    default:
      return theme.colors.border.medium;
  }
}
