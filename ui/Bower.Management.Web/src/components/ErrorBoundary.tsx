import React from "react";

interface ErrorBoundaryState {
  hasError: boolean;
}

export class ErrorBoundary extends React.Component<
  React.PropsWithChildren,
  ErrorBoundaryState
> {
  override state: ErrorBoundaryState = { hasError: false };

  static getDerivedStateFromError(): ErrorBoundaryState {
    return { hasError: true };
  }

  override render() {
    if (this.state.hasError) {
      return (
        <main className="page-shell" role="alert">
          <section className="sheet sheet-body">
            <h1>Something went wrong</h1>
            <p>
              The console hit an unexpected display error. Reload the page to
              continue; collector operations are unaffected.
            </p>
            <button
              className="button button--primary"
              type="button"
              onClick={() => window.location.reload()}
            >
              Reload console
            </button>
          </section>
        </main>
      );
    }

    return this.props.children;
  }
}
