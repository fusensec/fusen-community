import { Component, ReactNode } from "react";

type Props = { children: ReactNode };
type State = { error: Error | null; info: string };

export class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null, info: "" };

  static getDerivedStateFromError(error: Error): State {
    return { error, info: "" };
  }

  componentDidCatch(error: Error, info: { componentStack: string }) {
    console.error("ErrorBoundary caught:", error, info);
    this.setState({ error, info: info.componentStack || "" });
  }

  reset = () => {
    this.setState({ error: null, info: "" });
  };

  render() {
    if (this.state.error) {
      return (
        <div className="min-h-screen flex items-center justify-center px-4">
          <div className="max-w-lg w-full card">
            <h1 className="text-xl font-bold text-red-400 mb-2">
              Something went wrong
            </h1>
            <p className="text-sm text-slate-300 mb-4">
              The page hit an unexpected error. This has been logged.
              You can try again, or reload the page.
            </p>
            <pre className="text-xs text-red-300 bg-red-950/40 border border-red-900 rounded p-3 overflow-auto max-h-40 mb-4">
              {this.state.error.message}
            </pre>
            <div className="flex gap-3">
              <button onClick={this.reset} className="btn-primary">
                Try again
              </button>
              <button
                onClick={() => window.location.reload()}
                className="btn-secondary"
              >
                Reload page
              </button>
            </div>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
