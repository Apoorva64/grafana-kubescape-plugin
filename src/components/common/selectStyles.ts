import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';

/**
 * Shared styling for native select controls. Grafana's global styles leave
 * bare selects without a usable height, so set an explicit standard control
 * height and box model.
 */
export function getSelectStyles(theme: GrafanaTheme2) {
  const controlHeight = theme.spacing.gridSize * theme.components.height.md;
  return css`
    box-sizing: border-box;
    height: ${controlHeight}px;
    min-height: ${controlHeight}px;
    padding: 0 ${theme.spacing(1)};
    background: ${theme.components.input.background};
    color: ${theme.components.input.text};
    border: 1px solid ${theme.components.input.borderColor};
    border-radius: ${theme.shape.radius.default};
    font-family: inherit;
    font-size: inherit;
    line-height: 1.4;
    cursor: pointer;

    &:hover {
      border-color: ${theme.components.input.borderHover};
    }

    &:focus-visible {
      outline: 2px solid ${theme.colors.primary.main};
      outline-offset: 2px;
    }
  `;
}
