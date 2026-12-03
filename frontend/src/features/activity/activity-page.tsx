import { Link } from "react-router-dom";
import { Activity, ArrowUpRight } from "lucide-react";
import { PageHeader } from "@/components/layout/page-header";
import { JobStatusPill } from "@/components/job-widgets";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/feedback";
import { ToolIcon } from "@/components/tool-icon";
import { useDashboard } from "@/lib/queries";
import { formatDate, formatDuration } from "@/lib/utils";

export default function ActivityPage() {
  const { data, isLoading, isError, error, refetch } = useDashboard();

  if (isError) {
    return (
      <ErrorState
        title="Activity unavailable"
        description={error instanceof Error ? error.message : "Recent activity could not be loaded."}
        onRetry={() => refetch()}
      />
    );
  }

  const jobs = data?.recent_jobs ?? [];

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Audit trail"
        title="Recent activity"
        description="Your latest executions with their status, target, duration and findings. Full audit events are available to administrators."
        actions={
          <Button variant="outline" asChild>
            <Link to="/history">
              Scan history <ArrowUpRight className="size-3.5" />
            </Link>
          </Button>
        }
      />

      {isLoading ? (
        <div className="space-y-2">
          {Array.from({ length: 6 }).map((_, index) => (
            <Skeleton key={index} className="h-16 w-full" />
          ))}
        </div>
      ) : jobs.length === 0 ? (
        <EmptyState
          icon={Activity}
          title="No activity recorded"
          description="Run a tool and your executions will be listed here with their outcomes."
          action={
            <Button variant="outline" size="sm" asChild>
              <Link to="/tools">Open the registry</Link>
            </Button>
          }
        />
      ) : (
        <Card>
          <CardContent className="pt-5">
            <ol className="relative space-y-4 border-l border-border/60 pl-5">
              {jobs.map((job) => (
                <li key={job.id} className="relative">
                  <span className="absolute -left-[26px] top-1.5 size-2 rounded-full bg-primary/70 ring-4 ring-background" />
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="flex min-w-0 items-start gap-2.5">
                      <span className="grid size-8 shrink-0 place-items-center rounded-md border border-border/70 bg-surface text-primary">
                        <ToolIcon name={job.tool_icon} className="size-4" />
                      </span>
                      <div className="min-w-0">
                        <Link to={`/jobs/${job.id}`} className="text-[13px] font-medium hover:text-primary">
                          {job.tool_name}
                        </Link>
                        <p className="mt-0.5 truncate font-mono text-[10.5px] text-muted-foreground">
                          {job.target ?? "local execution"} · {formatDuration(job.duration_ms)} · {job.finding_count} findings
                        </p>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <JobStatusPill status={job.status} />
                      <span className="text-[10.5px] text-muted-foreground">{formatDate(job.created_at)}</span>
                    </div>
                  </div>
                </li>
              ))}
            </ol>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
