import React from 'react';
import { AlertTriangle, RotateCcw } from 'lucide-react';

interface ErrorBoundaryState {
  hasError: boolean;
  message: string | null;
}

interface ErrorBoundaryProps {
  children: React.ReactNode;
}

export class ErrorBoundary extends React.Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = { hasError: false, message: null };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      message: error.message || 'An unexpected rendering error occurred.',
    };
  }

  componentDidCatch(error: Error): void {
    console.error('TraceNet UI ErrorBoundary caught:', error);
  }

  private handleReset = (): void => {
    this.setState({ hasError: false, message: null });
  };

  render(): React.ReactNode {
    if (this.state.hasError) {
      return (
        <div className="p-8 m-4 tn-panel border-crimson-500/40 text-center space-y-4 font-mono animate-fade-up">
          <div className="w-12 h-12 rounded-2xl bg-crimson-500/10 border border-crimson-500/35 flex items-center justify-center mx-auto">
            <AlertTriangle className="w-6 h-6 text-crimson-400" />
          </div>
          <div className="text-sm font-display font-semibold text-ink-100">
            Something went wrong while rendering this view
          </div>
          {this.state.message && (
            <div className="text-xs text-crimson-300 max-w-lg mx-auto break-words bg-carbon-925 border border-line-subtle rounded-xl p-3">
              {this.state.message}
            </div>
          )}
          <button type="button" onClick={this.handleReset} className="tn-btn-primary">
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Retry View</span>
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}
