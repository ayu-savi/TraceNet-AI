import { describe, it, expect, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { ErrorBoundary } from '../components/common/ErrorBoundary';

function CrashingChild(): never {
  throw new Error('Simulated crash');
}

describe('ErrorBoundary', () => {
  it('renders fallback UI when a child throws', () => {
    const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined);

    render(
      <ErrorBoundary>
        <CrashingChild />
      </ErrorBoundary>
    );

    expect(screen.getByText('Something went wrong while rendering this view')).toBeInTheDocument();
    expect(screen.getByText('Simulated crash')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Retry View/i })).toBeInTheDocument();

    consoleSpy.mockRestore();
  });
});
