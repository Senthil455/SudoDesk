import type { LucideIcon } from "lucide-react";
import { cn } from "@/lib/utils";
import { Skeleton } from "@/components/ui/feedback";

export function StatCard({
  label,
  value,
  icon: Icon,
  hint,
  loading,
  tone = "default",
}: {
  label: string;
  value: number | string;
  icon: LucideIcon;
  hint?: string;
  loading?: boolean;
  tone?: "default" | "primary" | "warning" | "danger";
}) {
  const toneClass = {
    default: "border-border/70 bg-surface/60 text-muted-foreground",
    primary: "border-primary/25 bg-primary/10 text-primary",
    warning: "border-amber-500/25 bg-amber-500/10 text-amber-300",
    danger: "border-red-500/25 bg-red-500/10 text-red-300",
  }[tone];

  return (
    <div className="panel p-4">
      <div className="flex items-start justify-between gap-3">
        <div className="space-y-1">
          <p className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">{label}</p>
          {loading ? <Skeleton className="h-7 w-16" /> : <p className="text-2xl font-semibold tabular-nums tracking-tight">{value}</p>}
        </div>
        <span className={cn("grid size-9 place-items-center rounded-lg border", toneClass)}>
          <Icon className="size-4" />
        </span>
      </div>
      {hint ? <p className="mt-2 text-[11px] text-muted-foreground/75">{hint}</p> : null}
    </div>
  );
}

export function StatusDot({ status, className }: { status: string; className?: string }) {
  const color =
    status === "healthy" || status === "online" || status === "available"
      ? "bg-emerald-400"
      : status === "degraded" || status === "unknown"
        ? "bg-amber-400"
        : "bg-red-400";
  return <span className={cn("inline-block size-1.5 rounded-full", color, className)} />;
}
