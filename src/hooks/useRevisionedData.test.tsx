import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { ApiError } from '../api/client';
import { DataResponse } from '../api/types';
import { useRevisionedData } from './useRevisionedData';

function Probe({ loadSummary }: { loadSummary: (revision: string | undefined, signal: AbortSignal) => Promise<DataResponse<unknown>> }) {
  const result = useRevisionedData<unknown, never>({ scopeKey: 'initial-sync-test', loadSummary });
  return (
    <div>
      <span data-testid="error">{result.summaryError?.code ?? 'none'}</span>
      <span data-testid="loading">{result.summaryLoading ? 'loading' : 'idle'}</span>
      <button type="button" onClick={result.refresh}>
        refresh
      </button>
    </div>
  );
}

describe('useRevisionedData initializing retries', () => {
  test('keeps initializing error visible while a refresh request is in flight', async () => {
    let resolveSecond!: (value: DataResponse<unknown>) => void;
    const loadSummary = jest
      .fn<Promise<DataResponse<unknown>>, [string | undefined, AbortSignal]>()
      .mockRejectedValueOnce(new ApiError('Data is still initializing.', { status: 503, code: 'initializing' }))
      .mockImplementationOnce(
        () =>
          new Promise<DataResponse<unknown>>((resolve) => {
            resolveSecond = resolve;
          })
      );

    render(<Probe loadSummary={loadSummary} />);
    await waitFor(() => expect(screen.getByTestId('error')).toHaveTextContent('initializing'));
    expect(screen.getByTestId('loading')).toHaveTextContent('idle');

    fireEvent.click(screen.getByRole('button', { name: 'refresh' }));
    await waitFor(() => expect(loadSummary).toHaveBeenCalledTimes(2));
    expect(screen.getByTestId('loading')).toHaveTextContent('loading');
    expect(screen.getByTestId('error')).toHaveTextContent('initializing');

    resolveSecond({
      meta: {
        domain: 'vulnerabilities',
        revision: 'rev-1',
        catalogRevision: null,
        state: 'ready',
        refreshing: false,
        scanAge: 'current',
        lastScanAt: null,
        oldestScanAt: null,
        unknownScanTimes: 0,
        lastSyncAt: null,
        lastSyncAttemptAt: null,
        generatedAt: '2026-12-25T10:00:00Z',
        warnings: [],
      },
      data: {},
    });
    await waitFor(() => expect(screen.getByTestId('error')).toHaveTextContent('none'));
    expect(screen.getByTestId('loading')).toHaveTextContent('idle');
  });
});
