import { useState } from "react";
import { Link } from "react-router-dom";
import { History, Search } from "lucide-react";
import { PageHeader } from "@/components/layout/page-header";
import { JobTable } from "@/components/job-widgets";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/feedback";
import { useJobs } from "@/lib/queries";
import { useDebounced } from "@/hooks/use-debounced";

export default function HistoryPage() {
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const debounced = useDebounced(search, 250);
  const { data, isLoading, isError, error, refetch } = useJobs({ page, search: debounced || undefined });
  const finished = data?.items.filter((job) => ["completed", "failed", "cancelled"].includes(job.status)) ?? [];

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Evidence trail"
        title="Scan history"
        description="Completed and failed executions with their targets, timings and findings. Open any job to export results or generate a report."
        actions={
          <Button variant="outline" asChild>
            <Link to="/reports">View reports</Link>
          </Button>
        }
      />

      <div className="panel flex items-center gap-3 p-3">
        <div className="relative min-w-0 flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={search}
            onChange={(event) => {
              setSearch(event.target.value);
              setPage(1);
            }}
            placeholder="Search scan history…"
            className="pl-9"
            aria-label="Search history"
          />
        </div>
        {data ? <Badge variant="secondary">{data.total} executions</Badge> : null}
      </div>

      {isError ? (
        <ErrorState
          title="History unavailable"
          description={error instanceof Error ? error.message : "The execution history could not be loaded."}
          onRetry={() => refetch()}
        />
      ) : isLoading ? (
        <div className="panel space-y-2 p-4">
          {Array.from({ length: 6 }).map((_, index) => (
            <Skeleton key={index} className="h-12 w-full" />
          ))}
        </div>
      ) : !finished.length ? (
        <EmptyState
          icon={History}
          title="No finished executions"
          description="Once a job completes or fails it is retained here with its full result metadata."
          action={
            <Button variant="outline" size="sm" asChild>
              <Link to="/tools">Run a tool</Link>
            </Button>
          }
        />
      ) : (
        <div className="panel overflow-hidden">
          <JobTable jobs={finished} />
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
    </div>
  );
}
