import { Link, useNavigate } from "react-router-dom";
import { ChevronRight } from "lucide-react";
import type { Finding, JobSummary } from "@/types";
import { Badge } from "@/components/ui/badge";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";
import { EmptyState } from "@/components/ui/feedback";
import { ToolIcon } from "@/components/tool-icon";
import { cn, formatDuration, jobStatusClasses, relativeTime, severityClasses } from "@/lib/utils";

export function JobStatusPill({ status, className }: { status: string; className?: string }) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide",
        jobStatusClasses[status] ?? jobStatusClasses.queued,
        className,
      )}
    >
      {["queued", "initializing", "running"].includes(status) ? (
        <span className="size-1.5 animate-pulse rounded-full bg-current" />
      ) : null}
      {status}
    </span>
  );
}

export function JobTable({ jobs, loading }: { jobs?: JobSummary[]; loading?: boolean }) {
  const navigate = useNavigate();
  if (loading) return <div className="p-5 text-xs text-muted-foreground">Loading jobs…</div>;
  if (!jobs || jobs.length === 0) {
    return <EmptyState title="No executions yet" description="Run a tool from the registry and its job will appear here." />;
  }
  return (
    <Table>
      <THead>
        <TR>
          <TH>Tool</TH>
          <TH>Target</TH>
          <TH>Status</TH>
          <TH>Duration</TH>
          <TH>Findings</TH>
          <TH>Started</TH>
          <TH className="text-right">Open</TH>
        </TR>
      </THead>
      <TBody>
        {jobs.map((job) => (
          <TR key={job.id} className="cursor-pointer" onClick={() => navigate(`/jobs/${job.id}`)}>
            <TD>
              <div className="flex items-center gap-2">
                <span className="grid size-6 place-items-center rounded border border-border/70 bg-surface text-primary">
                  <ToolIcon name={job.tool_icon} className="size-3" />
                </span>
                <span className="font-medium">{job.tool_name}</span>
              </div>
            </TD>
            <TD className="max-w-[180px] truncate font-mono text-[11.5px] text-muted-foreground">{job.target ?? "—"}</TD>
            <TD><JobStatusPill status={job.status} /></TD>
            <TD className="tabular-nums text-muted-foreground">{formatDuration(job.duration_ms)}</TD>
            <TD>
              {job.finding_count > 0 ? <Badge variant="warning">{job.finding_count}</Badge> : <span className="text-muted-foreground">0</span>}
            </TD>
            <TD className="whitespace-nowrap text-muted-foreground">{relativeTime(job.created_at)}</TD>
            <TD className="text-right">
              <Link to={`/jobs/${job.id}`} className="inline-flex text-muted-foreground hover:text-primary" aria-label="View job">
                <ChevronRight className="size-4" />
              </Link>
            </TD>
          </TR>
        ))}
      </TBody>
    </Table>
  );
}

export function FindingsList({ findings }: { findings: Finding[] }) {
  if (findings.length === 0) {
    return (
      <p className="rounded-lg border border-border/60 bg-surface/50 px-4 py-5 text-xs text-muted-foreground">
        No findings were recorded for this execution. That does not prove the target is secure — review the raw output.
      </p>
    );
  }
  return (
    <ul className="space-y-2">
      {findings.map((finding, index) => (
        <li key={finding.id ?? `${finding.title}-${index}`} className="rounded-lg border border-border/70 bg-surface/50 p-3.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className={cn("rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide", severityClasses[finding.severity] ?? severityClasses.info)}>
              {finding.severity}
            </span>
            <p className="text-[12.5px] font-medium">{finding.title}</p>
          </div>
          {finding.description ? <p className="mt-2 text-[11.5px] leading-relaxed text-muted-foreground">{finding.description}</p> : null}
          {finding.evidence ? (
            <pre className="mt-2 max-h-32 overflow-auto rounded border border-border/60 bg-[#080C11] p-2 font-mono text-[10.5px] text-slate-300">{finding.evidence}</pre>
          ) : null}
          {finding.recommendation ? (
            <p className="mt-2 text-[11px] leading-relaxed text-primary/80">
              <span className="font-semibold uppercase tracking-wide text-primary/70">Recommendation: </span>
              {finding.recommendation}
            </p>
          ) : null}
        </li>
      ))}
    </ul>
  );
}
