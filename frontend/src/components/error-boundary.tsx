import { Component, type ErrorInfo, type ReactNode } from "react";
import { AlertTriangle } from "lucide-react";

interface Props {
  children: ReactNode;
}

interface State {
  error: Error | null;
}

export class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    // Surface the failure in the console without leaking details into the UI.
    console.error("SudoDesk UI error", error, info.componentStack);
  }

  render() {
    if (this.state.error) {
      return (
        <div className="grid min-h-screen place-items-center bg-background px-6">
          <div className="max-w-md space-y-4 text-center">
            <span className="mx-auto grid size-12 place-items-center rounded-xl border border-red-500/30 bg-red-500/10 text-red-300">
              <AlertTriangle className="size-5" />
            </span>
            <div className="space-y-1.5">
              <h1 className="text-lg font-semibold tracking-tight">The workspace hit an unexpected error</h1>
              <p className="text-xs leading-relaxed text-muted-foreground">
                Your session is intact. Reload the page to continue; if the problem persists, contact an administrator
                with the time of the failure.
              </p>
            </div>
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="inline-flex h-9 items-center rounded-md bg-primary px-4 text-sm font-medium text-primary-foreground"
            >
              Reload SudoDesk
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
