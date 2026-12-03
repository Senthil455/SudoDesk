import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import {
  ArrowLeft,
  Braces,
  Download,
  FileText,
  Loader2,
  Play,
  Square,
  Terminal,
  User as UserIcon,
} from "lucide-react";
import { Link } from "react-router-dom";
import type { Job } from "@/types";
import { PageHeader } from "@/components/layout/page-header";
import { FindingsList, JobStatusPill } from "@/components/job-widgets";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { EmptyState, ErrorState, Spinner } from "@/components/ui/feedback";
import { ToolIcon } from "@/components/tool-icon";
import { api, ApiError } from "@/lib/api";
import { useCancelJob, useJob, useJobLogs } from "@/lib/queries";
import { useJobLive } from "@/hooks/use-job-live";
import { cn, downloadText, formatBytes, formatDate, formatDuration } from "@/lib/utils";

export function JobDetail({ jobId }: { jobId: string }) {
  const { data: job, isLoading, isError, error, refetch } = useJob(jobId);
  const { data: logs } = useJobLogs(jobId);
  const cancel = useCancelJob();
  const client = useQueryClient();
  useJobLive(jobId);

  if (isLoading) {
    return (
      <div className="flex h-64 items-center justify-center gap-3 text-sm text-muted-foreground">
        <Spinner /> Loading job…
      </div>
    );
  }
  if (isError || !job) {
    return (
      <ErrorState
        title="Job not found"
        description={error instanceof Error ? error.message : "This job does not exist or belongs to another account."}
        onRetry={() => refetch()}
        action={
          <Button variant="outline" size="sm" asChild>
            <Link to="/jobs">Back to jobs</Link>
          </Button>
        }
      />
    );
  }

  const active = ["queued", "initializing", "running"].includes(job.status);
  const finished = ["completed", "failed", "cancelled"].includes(job.status);

  async function generateReport(format: string) {
    try {
      const report = await api.post<{ download_url: string }>("/reports", {
        job_id: job!.id,
        title: `${job!.tool?.name ?? "Assessment"} · ${job!.target ?? "local execution"}`,
        format,
      });
      client.invalidateQueries({ queryKey: ["reports"] });
      toast.success("Report generated");
      window.open(report.download_url, "_blank", "noopener,noreferrer");
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : "Report generation failed");
    }
  }

  return (
    <div className="space-y-5">
      <Button variant="ghost" size="sm" asChild className="-ml-2">
        <Link to="/jobs">
          <ArrowLeft className="size-3.5" /> Running jobs
        </Link>
      </Button>

      <PageHeader
        eyebrow={`Job ${job.id.slice(0, 8)}`}
        title={job.tool?.name ?? job.tool_id}
        description={`${job.target ? `Target: ${job.target}` : "Local execution"} · created ${formatDate(job.created_at)}`}
        actions={
          <>
            <JobStatusPill status={job.status} />
            {active ? (
              <Button
                variant="destructive"
                size="sm"
                loading={cancel.isPending}
                onClick={() =>
                  cancel.mutate(job.id, {
                    onSuccess: () => toast.success("Cancellation requested"),
                    onError: (err) => toast.error(err instanceof Error ? err.message : "Cancellation failed"),
                  })
                }
              >
                <Square className="size-3.5" /> Cancel
              </Button>
            ) : null}
            {finished ? (
              <>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => downloadText(`sudodesk-${job.tool_id}-${job.id.slice(0, 8)}.json`, JSON.stringify(job, null, 2))}
                >
                  <Download className="size-3.5" /> Export JSON
                </Button>
                <Button size="sm" variant="secondary" onClick={() => void generateReport("pdf")}>
                  <FileText className="size-3.5" /> PDF report
                </Button>
              </>
            ) : null}
          </>
        }
      />

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {[
          { label: "Status", value: job.status, icon: Play },
          { label: "Duration", value: formatDuration(job.duration_ms), icon: Loader2 },
          { label: "Findings", value: String(job.findings.length), icon: Braces },
          { label: "Output", value: formatBytes(job.output_text?.length ?? 0), icon: Terminal },
        ].map((item) => (
          <div key={item.label} className="panel p-3.5">
            <p className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">{item.label}</p>
            <p className="mt-1 text-sm font-medium capitalize">{item.value}</p>
          </div>
        ))}
      </div>

      <div className="grid gap-4 xl:grid-cols-[1fr_300px]">
        <Card>
          <CardHeader>
            <CardTitle>Execution record</CardTitle>
            <p className="text-xs text-muted-foreground">
              Output is sanitized and stored exactly as produced by the isolated worker.
            </p>
          </CardHeader>
          <CardContent className="space-y-4">
            {active ? (
              <div className="space-y-1.5">
                <div className="flex justify-between text-[10.5px] text-muted-foreground">
                  <span className="inline-flex items-center gap-1.5">
                    <Loader2 className="size-3 animate-spin text-primary" /> {job.status}
                  </span>
                  <span>{job.progress}%</span>
                </div>
                <div className="h-1.5 overflow-hidden rounded-full bg-white/[0.06]">
                  <div className="h-full rounded-full bg-primary transition-all" style={{ width: `${job.progress}%` }} />
                </div>
              </div>
            ) : null}

            {job.error ? (
              <div className="rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-[11.5px] leading-relaxed text-red-300">
                {job.error}
              </div>
            ) : null}

            <Tabs defaultValue="output">
              <TabsList>
                <TabsTrigger value="output">Output</TabsTrigger>
                <TabsTrigger value="findings">Findings ({job.findings.length})</TabsTrigger>
                <TabsTrigger value="summary">Summary</TabsTrigger>
                <TabsTrigger value="logs">Logs ({logs?.items.length ?? 0})</TabsTrigger>
              </TabsList>
              <TabsContent value="output">
                {job.output_text ? (
                  <pre className="code-block max-h-[52vh] whitespace-pre-wrap">{job.output_text}</pre>
                ) : (
                  <EmptyState icon={Terminal} title="No output" description="The worker has not produced text output for this job." className="py-10" />
                )}
              </TabsContent>
              <TabsContent value="findings">
                <FindingsList findings={job.findings} />
              </TabsContent>
              <TabsContent value="summary">
                {job.summary ? (
                  <pre className="code-block max-h-[46vh] whitespace-pre-wrap">{JSON.stringify(job.summary, null, 2)}</pre>
                ) : (
                  <EmptyState icon={Braces} title="No structured summary" description="This job did not return structured data." className="py-10" />
                )}
              </TabsContent>
              <TabsContent value="logs">
                {logs?.items.length ? (
                  <div className="max-h-[46vh] space-y-1 overflow-y-auto pr-1">
                    {logs.items.map((log) => (
                      <div key={log.sequence} className="flex items-start gap-2.5 rounded border border-border/50 bg-surface/40 px-2.5 py-1.5 font-mono text-[10.5px]">
                        <span className="w-6 shrink-0 text-right text-muted-foreground/50">{log.sequence}</span>
                        <span className={cn("w-12 shrink-0 uppercase", log.level === "error" ? "text-red-400" : log.level === "warning" ? "text-amber-400" : "text-primary/70")}>
                          {log.level}
                        </span>
                        <span className="text-muted-foreground">{log.message}</span>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="py-8 text-center text-xs text-muted-foreground">No log entries recorded.</p>
                )}
              </TabsContent>
            </Tabs>
          </CardContent>
        </Card>

        <div className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Job metadata</CardTitle>
            </CardHeader>
            <CardContent className="space-y-3 text-[11.5px]">
              <Meta label="Job ID" value={job.id} mono truncate />
              <Meta label="Tool" value={job.tool?.name ?? job.tool_id} />
              <Meta label="Owner" value={job.user?.full_name ?? "—"} icon />
              <Meta label="Target" value={job.target ?? "Local execution"} mono />
              <Meta label="Created" value={formatDate(job.created_at)} />
              <Meta label="Started" value={formatDate(job.started_at)} />
              <Meta label="Finished" value={formatDate(job.finished_at)} />
              <Meta label="Authorization" value={job.authorization_confirmed ? "Confirmed" : "Not required"} />
              {job.authorization_reference ? <Meta label="Reference" value={job.authorization_reference} /> : null}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Parameters</CardTitle>
            </CardHeader>
            <CardContent>
              <pre className="code-block max-h-64 whitespace-pre-wrap">{JSON.stringify(job.params, null, 2)}</pre>
            </CardContent>
          </Card>

          {job.tool ? (
            <Button variant="outline" className="w-full" asChild>
              <Link to={job.tool.category === "cryptography" ? "/cryptography" : `/tools/${job.tool.id}`}>
                <ToolIcon name={job.tool.icon} className="size-4" /> Open tool workspace
              </Link>
            </Button>
          ) : null}
        </div>
      </div>
    </div>
  );
}

function Meta({
  label,
  value,
  mono,
  truncate,
  icon,
}: {
  label: string;
  value: string;
  mono?: boolean;
  truncate?: boolean;
  icon?: boolean;
}) {
  return (
    <div className="flex items-start justify-between gap-3">
      <span className="shrink-0 text-muted-foreground/70">{label}</span>
      <span className={cn("text-right text-foreground", mono && "font-mono text-[10.5px]", truncate && "max-w-[170px] truncate")}>
        {icon ? <UserIcon className="mr-1 inline size-3 text-muted-foreground" /> : null}
        {value}
      </span>
    </div>
  );
}

export function jobToCsv(job: Job): string {
  const rows = [
    ["Job ID", job.id],
    ["Tool", job.tool_id],
    ["Status", job.status],
    ["Target", job.target ?? ""],
    ["Created", job.created_at],
    ["Duration (ms)", String(job.duration_ms ?? "")],
  ];
  return rows.map((row) => row.map((cell) => `"${cell.replace(/"/g, '""')}"`).join(",")).join("\n");
}

export { Badge };
