import React, { useEffect, useMemo, useState } from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { Button, Checkbox, Input, RadioButtonGroup, useStyles2, useTheme2 } from '@grafana/ui';
import { Choice, Domain, Severity, SEVERITIES, SeverityCounts, TriFilter } from '../../api/types';
import { EM_DASH } from '../../utils/format';
import { SyncNowButton } from './SyncNowButton';
import { getSeverityColor } from './severity';

type MultiFilterProps = {
  label: string;
  choices: Choice[];
  selected: string[];
  onChange: (values: string[]) => void;
  loading?: boolean;
};

function MultiCheckboxFilter({ label, choices, selected, onChange, loading }: MultiFilterProps) {
  const styles = useStyles2(getStyles);
  const options = useMemo(() => {
    const map = new Map<string, string>();
    choices.forEach((choice) => map.set(choice.value, choice.label));
    selected.forEach((value) => {
      if (!map.has(value)) {
        map.set(value, value);
      }
    });
    return Array.from(map.entries()).map(([value, optionLabel]) => ({ value, label: optionLabel }));
  }, [choices, selected]);

  const summary = selected.length === 0 ? 'All authorized' : selected.length === 1 ? selected[0] : `${selected.length} selected`;

  return (
    <details className={styles.details}>
      <summary className={styles.summary} title={selected.length > 0 ? `${label}: ${selected.join(', ')}` : undefined}>
        <span className={styles.filterLabel}>{label}</span>
        <span className={styles.filterValue}>{summary}</span>
        <span className={styles.filterCaret} aria-hidden="true">
          ▾
        </span>
      </summary>
      <div className={styles.checkList} role="group" aria-label={`${label} filter`}>
        {loading ? <span className={styles.muted}>Loading choices…</span> : null}
        {!loading && options.length === 0 ? <span className={styles.muted}>No authorized choices</span> : null}
        {options.map((option) => {
          const checked = selected.includes(option.value);
          return (
            <div key={option.value} className={styles.checkItem}>
              <Checkbox
                label={option.label}
                checked={checked}
                onChange={(event) => {
                  if (event.currentTarget.checked) {
                    onChange([...selected, option.value].slice(0, 50));
                  } else {
                    onChange(selected.filter((value) => value !== option.value));
                  }
                }}
              />
            </div>
          );
        })}
        {selected.length > 0 ? (
          <Button type="button" size="sm" variant="secondary" fill="text" onClick={() => onChange([])}>
            Clear {label.toLowerCase()}
          </Button>
        ) : null}
      </div>
    </details>
  );
}

type Props = {
  domain: Domain;
  scopeLabel?: string;
  namespaceChoices: Choice[];
  kindChoices: Choice[];
  choicesLoading?: boolean;
  namespaces: string[];
  kinds: string[];
  onNamespacesChange: (values: string[]) => void;
  onKindsChange: (values: string[]) => void;

  search?: string;
  onSearchChange?: (value: string) => void;
  searchLabel?: string;
  searchPlaceholder?: string;

  showVulnerabilityFilters?: boolean;
  severityChoices?: SeverityCounts | null;
  selectedSeverities?: Severity[];
  onSeveritiesChange?: (values: Severity[]) => void;
  fixable?: TriFilter | '';
  onFixableChange?: (value: TriFilter | '') => void;
  inUse?: TriFilter | '';
  onInUseChange?: (value: TriFilter | '') => void;

  onRefresh: () => void;
  refreshing?: boolean;
  extraControls?: React.ReactNode;
};

export function DebouncedSearch({
  value,
  onChange,
  label,
  placeholder,
}: {
  value: string;
  onChange: (value: string) => void;
  label: string;
  placeholder: string;
}) {
  const styles = useStyles2(getStyles);
  const [text, setText] = useState(value);
  const [lastSynced, setLastSynced] = useState(value);

  if (value !== lastSynced) {
    setLastSynced(value);
    setText(value);
  }

  useEffect(() => {
    const timer = window.setTimeout(() => {
      const trimmed = text.trim().slice(0, 128);
      if (trimmed !== value.trim()) {
        onChange(trimmed);
      }
    }, 250);
    return () => window.clearTimeout(timer);
  }, [text, value, onChange]);

  return (
    <label className={styles.searchLabel}>
      <span>{label}</span>
      <Input
        id="kubescape-search"
        aria-label={label}
        placeholder={placeholder}
        value={text}
        maxLength={128}
        onChange={(event) => setText(event.currentTarget.value)}
        suffix={
          text ? (
            <button
              type="button"
              className={styles.clearInput}
              aria-label="Clear search"
              onClick={() => {
                setText('');
              }}
            >
              ×
            </button>
          ) : undefined
        }
      />
    </label>
  );
}

export function ScopeBar({
  domain,
  scopeLabel,
  namespaceChoices,
  kindChoices,
  choicesLoading,
  namespaces,
  kinds,
  onNamespacesChange,
  onKindsChange,
  search,
  onSearchChange,
  searchLabel = 'Search',
  searchPlaceholder = 'Search IDs, names, packages, and images',
  showVulnerabilityFilters,
  severityChoices,
  selectedSeverities = [],
  onSeveritiesChange,
  fixable = '',
  onFixableChange,
  inUse = '',
  onInUseChange,
  onRefresh,
  refreshing,
  extraControls,
}: Props) {
  const theme = useTheme2();
  const styles = useStyles2(getStyles);
  const domainLabel = scopeLabel ?? (domain === 'vulnerabilities' ? 'Vulnerabilities' : 'Compliance');

  const toggleSeverity = (severity: Severity) => {
    const next = selectedSeverities.includes(severity)
      ? selectedSeverities.filter((value) => value !== severity)
      : [...selectedSeverities, severity];
    onSeveritiesChange?.(next);
  };

  return (
    <section className={styles.scopeBar} aria-label={`${domainLabel} scope and filters`}>
      <div className={styles.topRow}>
        <span className={styles.filterIcon} aria-hidden="true">
          <svg width="16" height="16" viewBox="0 0 16 16" fill="none" xmlns="http://www.w3.org/2000/svg">
            <path d="M2 4h12M4.5 8h7M6.5 12h3" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
          </svg>
        </span>
        <div className={styles.scopeControls}>
          <MultiCheckboxFilter
            label="Namespaces"
            choices={namespaceChoices}
            selected={namespaces}
            onChange={onNamespacesChange}
            loading={choicesLoading}
          />
          <MultiCheckboxFilter
            label="Kinds"
            choices={kindChoices}
            selected={kinds}
            onChange={onKindsChange}
            loading={choicesLoading}
          />
          {onSearchChange ? (
            <DebouncedSearch
              value={search || ''}
              onChange={onSearchChange}
              label={searchLabel}
              placeholder={searchPlaceholder}
            />
          ) : null}
        </div>
        <div className={styles.actions}>
          <Button
            type="button"
            size="sm"
            variant="primary"
            icon="sync"
            onClick={onRefresh}
            disabled={refreshing}
            tooltip="Reload the currently published data. This does not run a scanner."
          >
            {refreshing ? 'Refreshing…' : 'Refresh view'}
          </Button>
          <SyncNowButton />
          {extraControls}
        </div>
      </div>

      {showVulnerabilityFilters ? (
        <div className={styles.filterRow}>
          <div className={styles.severityGroup} role="group" aria-label="Severity filter">
            {SEVERITIES.map((severity) => {
              const key = severity.toLowerCase() as keyof SeverityCounts;
              const count = severityChoices ? severityChoices[key] : null;
              const pressed = selectedSeverities.includes(severity);
              const color = getSeverityColor(theme, severity);
              return (
                <button
                  key={severity}
                  type="button"
                  className={`${styles.severityChip} ${pressed ? styles.severityChipSelected : ''}`}
                  aria-pressed={pressed}
                  onClick={() => toggleSeverity(severity)}
                  title={
                    count === null
                      ? 'Severity count unavailable: no measured reports'
                      : `${severity}: ${count} distinct image findings`
                  }
                  style={pressed ? { borderColor: color, boxShadow: `inset 0 0 0 1px ${color}` } : undefined}
                >
                  <span className={styles.chipDot} style={{ background: color }} aria-hidden="true" />
                  <span>{severity}</span>
                  <span className={styles.chipCount}>{count === null ? EM_DASH : count}</span>
                </button>
              );
            })}
          </div>
          {severityChoices === null ? (
            <span className={styles.muted}>No measured reports. Severity counts are unavailable.</span>
          ) : null}

          {onFixableChange ? (
            <div className={styles.radioGroup}>
              <span className={styles.radioLabel}>Fix availability</span>
              <RadioButtonGroup<string>
                aria-label="Fix availability"
                size="sm"
                value={fixable || ''}
                options={[
                  { label: 'Any', value: '' },
                  { label: 'Available', value: 'true' },
                  { label: 'Unavailable', value: 'false' },
                  { label: 'Unknown', value: 'unknown' },
                ]}
                onChange={(value) => onFixableChange(value as TriFilter | '')}
              />
            </div>
          ) : null}

          {onInUseChange ? (
            <div className={styles.radioGroup}>
              <span className={styles.radioLabel}>Runtime relevance</span>
              <RadioButtonGroup<string>
                aria-label="Runtime relevance"
                size="sm"
                value={inUse || ''}
                options={[
                  { label: 'Any', value: '' },
                  { label: 'Relevant', value: 'true' },
                  { label: 'Not relevant', value: 'false' },
                  { label: 'Unknown', value: 'unknown' },
                ]}
                onChange={(value) => onInUseChange(value as TriFilter | '')}
              />
            </div>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
  scopeBar: css`
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(1)};
    margin-bottom: ${theme.spacing(0.5)};
  `,
  topRow: css`
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: ${theme.spacing(1)};
    align-items: center;
  `,
  filterIcon: css`
    display: inline-flex;
    align-items: center;
    color: ${theme.colors.text.secondary};
    flex: 0 0 auto;
  `,
  scopeControls: css`
    display: flex;
    flex-wrap: wrap;
    gap: ${theme.spacing(0.75)};
    align-items: center;
    flex: 1 1 360px;
  `,
  actions: css`
    display: flex;
    flex-wrap: wrap;
    gap: ${theme.spacing(1)};
    align-items: center;
  `,
  details: css`
    position: relative;
    min-width: 150px;
    max-width: 280px;
  `,
  summary: css`
    cursor: pointer;
    padding: ${theme.spacing(0.5, 1)};
    border: 1px solid ${theme.colors.border.medium};
    border-radius: ${theme.shape.radius.default};
    background: ${theme.colors.background.primary};
    color: ${theme.colors.text.primary};
    font-size: ${theme.typography.bodySmall.fontSize};
    white-space: nowrap;
    max-width: 280px;
    display: flex;
    align-items: center;
    gap: ${theme.spacing(0.75)};
    list-style: none;

    &::-webkit-details-marker {
      display: none;
    }

    &:focus-visible {
      outline: 2px solid ${theme.colors.primary.main};
      outline-offset: 2px;
    }
  `,
  filterLabel: css`
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  filterValue: css`
    color: ${theme.colors.text.primary};
    font-weight: ${theme.typography.fontWeightMedium};
    overflow: hidden;
    text-overflow: ellipsis;
    flex: 1 1 auto;
  `,
  filterCaret: css`
    color: ${theme.colors.text.secondary};
    font-size: 10px;
    flex: 0 0 auto;
  `,
  checkList: css`
    position: absolute;
    z-index: ${theme.zIndex.dropdown};
    top: calc(100% + 4px);
    left: 0;
    min-width: 240px;
    max-width: 340px;
    max-height: 280px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(0.5)};
    padding: ${theme.spacing(1)};
    border: 1px solid ${theme.colors.border.medium};
    border-radius: ${theme.shape.radius.default};
    background: ${theme.colors.background.elevated};
    box-shadow: ${theme.shadows.z2};
  `,
  checkItem: css`
    padding: ${theme.spacing(0.25)} 0;
  `,
  searchLabel: css`
    display: flex;
    flex-direction: row;
    align-items: center;
    gap: ${theme.spacing(0.75)};
    font-size: ${theme.typography.bodySmall.fontSize};
    color: ${theme.colors.text.secondary};
    flex: 0 1 280px;
    min-width: 220px;
    max-width: 300px;
  `,
  clearInput: css`
    border: none;
    background: transparent;
    color: ${theme.colors.text.secondary};
    cursor: pointer;
    font-size: 16px;
    line-height: 1;
    padding: 0 ${theme.spacing(0.5)};

    &:focus-visible {
      outline: 2px solid ${theme.colors.primary.main};
    }
  `,
  filterRow: css`
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: ${theme.spacing(1)};
  `,
  severityGroup: css`
    display: flex;
    flex-wrap: wrap;
    gap: ${theme.spacing(0.75)};
  `,
  severityChip: css`
    display: inline-flex;
    align-items: center;
    gap: ${theme.spacing(0.5)};
    padding: ${theme.spacing(0.375, 0.875)};
    border: 1px solid ${theme.colors.border.medium};
    border-radius: ${theme.shape.radius.pill};
    background: ${theme.colors.background.secondary};
    color: ${theme.colors.text.primary};
    font-size: ${theme.typography.bodySmall.fontSize};
    cursor: pointer;

    &:focus-visible {
      outline: 2px solid ${theme.colors.primary.main};
      outline-offset: 2px;
    }
  `,
  severityChipSelected: css`
    font-weight: ${theme.typography.fontWeightMedium};
    background: ${theme.colors.action.selected};
  `,
  chipDot: css`
    width: 8px;
    height: 8px;
    border-radius: 50%;
    flex: 0 0 auto;
  `,
  chipCount: css`
    color: ${theme.colors.text.secondary};
    font-variant-numeric: tabular-nums;
  `,
  radioGroup: css`
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: ${theme.spacing(0.75)};
  `,
  radioLabel: css`
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  muted: css`
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
});
