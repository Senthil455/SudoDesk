import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ClipboardList, Search } from "lucide-react";
import { PageHeader } from "@/components/layout/page-header";
import { JobTable } from "@/components/job-widgets";
import { Button } from "@/components/ui/button";
import { Input, Select } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/feedback";
import { useJobs } from "@/lib/queries";
import { useDebounced } from "@/hooks/use-debounced";
import { cn } from "@/lib/utils";

const STATUSES = ["", "queued", "initializing", "running", "completed", "failed", "cancelled"];

export default function JobsPage() {
  const [params, setParams] = useSearchParams();
  const [status, setStatus] = useState(params.get("status") ?? "");
  const [search, setSearch] = useState(params.get("search") ?? "");
  const [page, setPage] = useState(1);
  const debounced = useDebounced(search, 250);
  const { data, isLoading, isError, error, refetch } = useJobs({ page, status: status || undefined, search: debounced || undefined });

  function changeStatus(value: string) {
    setStatus(value);
    setPage(1);
    const next = new URLSearchParams(params);
    if (value) next.set("status", value);
    else next.delete("status");
    setParams(next, { replace: true });
  }

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Execution environment"
        title="Running jobs"
        description="Every execution is tracked by job ID with live status, logs, output and ownership. You only see your own jobs."
        actions={
          <Button variant="outline" asChild>
            <Link to="/tools">Launch a tool</Link>
          </Button>
        }
      />

      <div className="panel flex flex-col gap-3 p-3 sm:flex-row sm:items-center">
        <div className="relative min-w-0 flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={search}
            onChange={(event) => {
              setSearch(event.target.value);
              setPage(1);
            }}
            placeholder="Search by tool, target or job…"
            className="pl-9"
            aria-label="Search jobs"
          />
        </div>
        <Select value={status} onChange={(event) => changeStatus(event.target.value)} aria-label="Filter by status" className="sm:w-[170px]">
          {STATUSES.map((item) => (
            <option key={item || "all"} value={item}>
              {item ? item.replace(/_/g, " ") : "All statuses"}
            </option>
          ))}
        </Select>
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        {STATUSES.map((item) => (
          <button
            key={item || "all"}
            type="button"
            onClick={() => changeStatus(item)}
            className={cn(
              "rounded-full border px-3 py-1 text-[11px] font-medium capitalize transition-colors",
              status === item
                ? "border-primary/40 bg-primary/10 text-primary"
                : "border-border/70 text-muted-foreground hover:text-foreground",
            )}
          >
            {item ? item.replace(/_/g, " ") : "All"}
          </button>
        ))}
        {data ? (
          <Badge variant="outline" className="ml-auto">
            {data.total} job{data.total === 1 ? "" : "s"}
          </Badge>
        ) : null}
      </div>

      {isError ? (
        <ErrorState
          title="Jobs unavailable"
          description={error instanceof Error ? error.message : "The job list could not be loaded."}
          onRetry={() => refetch()}
        />
      ) : isLoading ? (
        <div className="panel space-y-2 p-4">
          {Array.from({ length: 6 }).map((_, index) => (
            <Skeleton key={index} className="h-12 w-full" />
          ))}
        </div>
      ) : !data?.items.length ? (
        <EmptyState
          icon={ClipboardList}
          title="No jobs found"
          description="Adjust the filters, or run a tool to create your first tracked execution."
          action={
            <Button variant="outline" size="sm" asChild>
              <Link to="/tools">Open the registry</Link>
            </Button>
          }
        />
      ) : (
        <div className="panel overflow-hidden">
          <JobTable jobs={data.items} />
        </div>
      )}

      {data && data.pages > 1 ? (
        <div className="flex items-center justify-between text-xs text-muted-foreground">
          <span>
            Page {data.page} of {data.pages}
          </span>
          <div className="flex gap-2">
            <Button variant="outline" size="sm" disabled={page <= 1} onClick={() => setPage((value) => value - 1)}>
              Previous
            </Button>
            <Button variant="outline" size="sm" disabled={page >= data.pages} onClick={() => setPage((value) => value + 1)}>
              Next
            </Button>
          </div>
        </div>
      ) : null}

      <p className="rounded-lg border border-border/60 bg-surface/40 px-4 py-3 text-[11px] leading-relaxed text-muted-foreground">
        Live updates stream over an authenticated WebSocket with polling as a fallback. Cancelling a queued job is
        best-effort; a running process is signalled and its final state is recorded.
      </p>
    </div>
  );
}
