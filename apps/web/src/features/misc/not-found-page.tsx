import { Link } from "react-router-dom";
import { Compass } from "lucide-react";
import { Button } from "@/components/ui/button";

export default function NotFoundPage() {
  return (
    <div className="grid min-h-[60vh] place-items-center">
      <div className="flex flex-col items-center gap-4 text-center">
        <span className="grid size-14 place-items-center rounded-2xl border border-border/70 bg-surface text-primary">
          <Compass className="size-6" />
        </span>
        <div className="space-y-1">
          <p className="font-mono text-[11px] uppercase tracking-[0.2em] text-muted-foreground">404 · route not found</p>
          <h1 className="text-xl font-semibold tracking-tight">This workspace does not exist</h1>
          <p className="max-w-sm text-xs leading-relaxed text-muted-foreground">
            The page may have moved, or the tool identifier is not registered on this deployment.
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" asChild>
            <Link to="/">Back to overview</Link>
          </Button>
          <Button asChild>
            <Link to="/tools">Browse tools</Link>
          </Button>
        </div>
      </div>
    </div>
  );
}
