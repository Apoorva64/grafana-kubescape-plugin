import React from 'react';
import { render, screen } from '@testing-library/react';
import { FixBreakdown, SeveritySummary } from './shared';

describe('vulnerability summary chips', () => {
  test('renders each non-zero severity as its own colored box', () => {
    render(
      <SeveritySummary
        counts={{
          critical: 2,
          high: 1,
          medium: 0,
          low: 3,
          negligible: 0,
          unknown: 0,
        }}
      />
    );

    for (const label of ['Critical: 2', 'High: 1', 'Low: 3']) {
      const item = screen.getByText(label);
      expect(item).toBeInTheDocument();
      expect(item.style.color).not.toBe('');
      expect(item.style.backgroundColor).not.toBe('');
      expect(item.style.borderColor).not.toBe('');
    }
    expect(screen.queryByText('Medium: 0')).not.toBeInTheDocument();
    expect(screen.queryByText('0 findings')).not.toBeInTheDocument();
  });

  test('renders fix availability with distinct status boxes', () => {
    render(<FixBreakdown fixes={{ available: 4, unavailable: 2, unknown: 1 }} />);

    const available = screen.getByText('Available: 4');
    const unavailable = screen.getByText('Unavailable: 2');
    const unknown = screen.getByText('Unknown: 1');

    expect(available.tagName).toBe('SPAN');
    expect(unavailable.tagName).toBe('SPAN');
    expect(unknown.tagName).toBe('SPAN');
    expect(available.className).not.toBe(unavailable.className);
    expect(available.className).not.toBe(unknown.className);
    expect(unavailable.className).not.toBe(unknown.className);
    expect(available.className).not.toContain('undefined');
  });
});
