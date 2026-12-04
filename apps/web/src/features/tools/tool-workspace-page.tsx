import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import {
  AlertTriangle,
  ArrowLeft,
  BookOpen,
  Braces,
  Download,
  ExternalLink,
  FileText,
  History,
  Loader2,
  Play,
  RotateCcw,
  Save,
  Square,
  Star,
  Terminal,
} from "lucide-react";
import type { Job, Tool, ToolParameter } from "@/types";
import { PageHeader } from "@/components/layout/page-header";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, Input, Select, Textarea } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { EmptyState, ErrorState, Spinner } from "@/components/ui/feedback";
import { FindingsList, JobStatusPill } from "@/components/job-widgets";
import { FileField } from "@/features/tools/file-field";
import { api, ApiError } from "@/lib/api";
import { queryKeys, useCancelJob, useJob, useJobLogs, useJobs, useToggleFavorite, useTool } from "@/lib/queries";
import { useJobLive } from "@/hooks/use-job-live";
import { cn, downloadText, formatBytes, formatDate, formatDuration } from "@/lib/utils";

type ParamValues = Record<string, string | number>;

function defaultsFor(tool: Tool): ParamValues {
  const values: ParamValues = {};
  for (const param of tool.parameters) {
    if (param.default !== null && param.default !== undefined) values[param.name] = param.default;
    else values[param.name] = "";
  }
  return values;
}

function formatLabel(tool: Tool, param: ToolParameter): string {
  if (tool.id === "nmap" && param.name === "profile") return "Scan profile";
  return param.label;
}

export default function ToolWorkspacePage() {
  const { toolId = "" } = useParams();
  const { data: tool, isLoading, isError, error, refetch } = useTool(toolId);
  const [params, setParams] = useState<ParamValues>({});
  const [authorized, setAuthorized] = useState(false);
  const [authorizationReference, setAuthorizationReference] = useState("");
  const [activeJobId, setActiveJobId] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const initializedFor = useRef<string | null>(null);

  const { data: history, isLoading: historyLoading } = useJobs({ toolId, page: 1 });
  const { data: job } = useJob(activeJobId ?? undefined);
  const { data: logs } = useJobLogs(activeJobId ?? undefined);
  const cancelJob = useCancelJob();
  const client = useQueryClient();
  const toggleFavorite = useToggleFavorite();
  useJobLive(activeJobId ?? undefined);

  useEffect(() => {
    if (!tool || initializedFor.current === tool.id) return;
    initializedFor.current = tool.id;
    setAuthorized(false);
    setAuthorizationReference("");
    setFormError(null);
    setActiveJobId(null);
    try {
      const saved = localStorage.getItem(`sudodesk.config.${tool.id}`);
      if (saved) {
        setParams({ ...defaultsFor(tool), ...(JSON.parse(saved) as ParamValues) });
        return;
      }
    } catch {
      // Ignore malformed local configuration.
    }
    setParams(defaultsFor(tool));
  }, [tool]);

  useEffect(() => {
    if (!activeJobId && history?.items.length) setActiveJobId(history.items[0].id);
  }, [history, activeJobId]);

  const active = useMemo(() => job?.status === "queued" || job?.status === "initializing" || job?.status === "running", [job]);
  const canRun = tool?.status === "available" && (!tool.requires_authorization || authorized);

  function setParam(name: string, value: string | number) {
    setParams((previous) => ({ ...previous, [name]: value }));
  }

  async function run() {
    if (!tool) return;
    setFormError(null);
    for (const param of tool.parameters) {
      if (param.required && !String(params[param.name] ?? "").trim()) {
        setFormError(`${param.label} is required`);
        return;
      }
    }
    if (tool.requires_authorization && !authorized) {
      setFormError("Confirm you are authorized to test this target before running.");
      return;
    }
    setRunning(true);
    try {
      const created = await api.post<Job>("/jobs", {
        tool_id: tool.id,
        params,
        authorization_confirmed: tool.requires_authorization ? authorized : false,
        authorization_reference: authorizationReference.trim() || null,
      });
      setActiveJobId(created.id);
      client.invalidateQueries({ queryKey: ["jobs"] });
      client.invalidateQueries({ queryKey: queryKeys.dashboard });
      toast.success(`${tool.name} job started`);
    } catch (err) {
      const message = err instanceof ApiError ? err.message : "The job could not be created";
      setFormError(message);
      toast.error(message);
    } finally {
      setRunning(false);
    }
  }

  async function generateReport(format: string) {
    if (!job) return;
    try {
      const report = await api.post<{ download_url: string; title: string }>("/reports", {
        job_id: job.id,
        title: `${job.tool?.name ?? "Assessment"} · ${job.target ?? "local execution"}`,
        format,
      });
      client.invalidateQueries({ queryKey: ["reports"] });
      toast.success("Report generated");
      window.open(report.download_url, "_blank", "noopener,noreferrer");
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : "Report generation failed");
    }
  }

  if (isLoading) {
    return (
      <div className="flex h-64 items-center justify-center gap-3 text-sm text-muted-foreground">
        <Spinner /> Loading tool…
      </div>
    );
  }

  if (isError || !tool) {
    return (
      <ErrorState
        title="Tool not found"
        description={error instanceof Error ? error.message : "This tool is not registered on this deployment."}
        onRetry={() => refetch()}
        action={
          <Button variant="outline" size="sm" asChild>
            <Link to="/tools">Back to registry</Link>
          </Button>
        }
      />
    );
  }

  const unavailable = tool.status !== "available";

  return (
    <div className="space-y-5">
      <Button variant="ghost" size="sm" asChild className="-ml-2">
        <Link to="/tools">
          <ArrowLeft className="size-3.5" /> All tools
        </Link>
      </Button>

      <PageHeader
        eyebrow={tool.category_name}
        title={tool.name}
        description={tool.description}
        actions={
          <>
            <Button
              variant="outline"
              size="sm"
              onClick={() =>
                toggleFavorite.mutate(
                  { toolId: tool.id, favorite: tool.favorite },
                  { onSuccess: () => toast.success(tool.favorite ? "Removed from favorites" : "Added to favorites") },
                )
              }
            >
              <Star className={cn("size-3.5", tool.favorite && "fill-primary text-primary")} />
              {tool.favorite ? "Favorited" : "Favorite"}
            </Button>
            {tool.launch_route ? (
              <Button variant="secondary" size="sm" asChild>
                <Link to={tool.launch_route}>
                  <ExternalLink className="size-3.5" /> Dedicated interface
                </Link>
              </Button>
            ) : null}
            <Button variant="outline" size="sm" asChild>
              <Link to={`/documentation?tool=${tool.id}`}>
                <BookOpen className="size-3.5" /> Docs
              </Link>
            </Button>
          </>
        }
      />

      <div className="flex flex-wrap items-center gap-2">
        <StatusBadge status={tool.status} />
        <Badge variant="outline">v{tool.version}</Badge>
        <Badge variant="outline">{tool.runtime}</Badge>
        <Badge variant={tool.danger_level === "high" ? "danger" : tool.danger_level === "medium" ? "warning" : "secondary"}>
          {tool.danger_level} impact
        </Badge>
        {tool.requires_authorization ? <Badge variant="warning">Authorization required</Badge> : null}
        {tool.tags.map((tag) => (
          <span key={tag} className="text-[10px] text-muted-foreground/60">
            #{tag}
          </span>
        ))}
      </div>

      {unavailable ? (
        <div className="flex items-start gap-3 rounded-lg border border-amber-500/30 bg-amber-500/[0.07] px-4 py-3">
          <AlertTriangle className="mt-0.5 size-4 shrink-0 text-amber-300" />
          <div className="text-xs leading-relaxed text-amber-100/90">
            <p className="font-medium text-amber-200">{tool.status === "planned" ? "Integration planned" : "Not available in this environment"}</p>
            <p className="mt-0.5 text-amber-100/70">{tool.availability_reason || "The backend reports this tool as unavailable."}</p>
          </div>
        </div>
      ) : null}

      <div className="grid gap-4 xl:grid-cols-[420px_1fr]">
        <div className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Configuration</CardTitle>
              <p className="text-xs text-muted-foreground">Inputs are validated server-side against the tool allowlist.</p>
            </CardHeader>
            <CardContent className="space-y-4">
              {tool.parameters.length === 0 ? (
                <p className="text-xs text-muted-foreground">This tool takes no configuration and runs a fixed operation.</p>
              ) : (
                tool.parameters.map((param) => {
                  const value = params[param.name] ?? "";
                  const disabled = unavailable || active;
                  if (param.type === "file") {
                    return (
                      <Field key={param.name} label={formatLabel(tool, param)} required={param.required} hint={param.help || param.placeholder}>
                        <FileField value={String(value)} onChange={(id) => setParam(param.name, id)} disabled={disabled} />
                      </Field>
                    );
                  }
                  if (param.type === "select") {
                    return (
                      <Field key={param.name} label={formatLabel(tool, param)} required={param.required} hint={param.help} htmlFor={`param-${param.name}`}>
                        <Select id={`param-${param.name}`} value={String(value)} onChange={(event) => setParam(param.name, event.target.value)} disabled={disabled}>
                          {param.options.map((option) => (
                            <option key={option.value} value={option.value}>
                              {option.label}
                            </option>
                          ))}
                        </Select>
                      </Field>
                    );
                  }
                  if (param.type === "textarea" || param.type === "pem") {
                    return (
                      <Field key={param.name} label={formatLabel(tool, param)} required={param.required} hint={param.help} htmlFor={`param-${param.name}`}>
                        <Textarea
                          id={`param-${param.name}`}
                          value={String(value)}
                          onChange={(event) => setParam(param.name, event.target.value)}
                          placeholder={param.placeholder}
                          maxLength={param.max_length}
                          disabled={disabled}
                          className={param.type === "pem" ? "font-mono text-[11px]" : undefined}
                        />
                      </Field>
                    );
                  }
                  return (
                    <Field key={param.name} label={formatLabel(tool, param)} required={param.required} hint={param.help} htmlFor={`param-${param.name}`}>
                      <Input
                        id={`param-${param.name}`}
                        type={param.type === "number" ? "number" : "text"}
                        value={String(value)}
                        onChange={(event) => setParam(param.name, param.type === "number" ? Number(event.target.value) : event.target.value)}
                        placeholder={param.placeholder}
                        min={param.min ?? undefined}
                        max={param.max ?? undefined}
                        maxLength={param.max_length}
                        disabled={disabled}
                        className={cn(["hash", "host", "ip", "ports", "url"].includes(param.type) && "font-mono text-[12px]")}
                      />
                    </Field>
                  );
                })
              )}

              {tool.requires_authorization ? (
                <div className="space-y-2 rounded-lg border border-amber-500/25 bg-amber-500/[0.05] p-3">
                  <label className="flex cursor-pointer items-start gap-2 text-[11.5px] leading-relaxed text-amber-100/90">
                    <input
                      type="checkbox"
                      checked={authorized}
                      onChange={(event) => setAuthorized(event.target.checked)}
                      disabled={unavailable || active}
                      className="mt-0.5 size-3.5 shrink-0 rounded border-border bg-background accent-[#00E599]"
                    />
                    I confirm I own this target or hold explicit written authorization to assess it.
                  </label>
                  <Input
                    value={authorizationReference}
                    onChange={(event) => setAuthorizationReference(event.target.value)}
                    placeholder="Authorization reference (optional, e.g. ticket ID)"
                    disabled={unavailable || active}
                    maxLength={255}
                    className="h-8 text-[11px]"
                  />
                </div>
              ) : null}

              {formError ? (
                <p role="alert" className="rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-[11px] leading-relaxed text-red-300">
                  {formError}
                </p>
              ) : null}

              <div className="flex flex-wrap gap-2">
                <Button onClick={() => void run()} loading={running} disabled={!canRun || active} className="flex-1">
                  <Play className="size-4" /> {active ? "Running…" : "Run job"}
                </Button>
                <Button
                  variant="outline"
                  size="icon"
                  title="Reset inputs"
                  aria-label="Reset inputs"
                  onClick={() => {
                    setParams(defaultsFor(tool));
                    setAuthorized(false);
                    setAuthorizationReference("");
                    setFormError(null);
                  }}
                  disabled={active}
                >
                  <RotateCcw className="size-4" />
                </Button>
                <Button
                  variant="outline"
                  size="icon"
                  title="Save configuration locally"
                  aria-label="Save configuration locally"
                  onClick={() => {
                    localStorage.setItem(`sudodesk.config.${tool.id}`, JSON.stringify(params));
                    toast.success("Configuration saved in this browser");
                  }}
                >
                  <Save className="size-4" />
                </Button>
                {active && activeJobId ? (
                  <Button
                    variant="destructive"
                    size="icon"
                    title="Cancel job"
                    aria-label="Cancel job"
                    loading={cancelJob.isPending}
                    onClick={() =>
                      cancelJob.mutate(activeJobId, {
                        onSuccess: () => toast.success("Cancellation requested"),
                        onError: (err) => toast.error(err instanceof Error ? err.message : "Cancellation failed"),
                      })
                    }
                  >
                    <Square className="size-4" />
                  </Button>
                ) : null}
              </div>

              <p className="text-[10.5px] leading-relaxed text-muted-foreground/70">
                Jobs run against the isolated execution worker. Output is stored on the job and can be turned into a report.
              </p>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex-row items-center justify-between space-y-0">
              <CardTitle>Execution history</CardTitle>
              <History className="size-4 text-muted-foreground" />
            </CardHeader>
            <CardContent className="space-y-1.5">
              {historyLoading ? (
                <p className="text-xs text-muted-foreground">Loading history…</p>
              ) : history?.items.length ? (
                history.items.slice(0, 6).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setActiveJobId(item.id)}
                    className={cn(
                      "flex w-full items-center gap-2 rounded-md border px-2.5 py-2 text-left transition-colors",
                      activeJobId === item.id
                        ? "border-primary/30 bg-primary/[0.07]"
                        : "border-border/60 bg-surface/40 hover:border-border",
                    )}
                  >
                    <JobStatusPill status={item.status} />
                    <span className="min-w-0 flex-1 truncate font-mono text-[10.5px] text-muted-foreground">{item.target ?? "local"}</span>
                    <span className="shrink-0 text-[10px] text-muted-foreground/70">{formatDuration(item.duration_ms)}</span>
                  </button>
                ))
              ) : (
                <p className="py-3 text-center text-xs text-muted-foreground">No previous executions for this tool.</p>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Tool notes</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2 text-[11.5px] leading-relaxed text-muted-foreground">
              {tool.notes ? <p>{tool.notes}</p> : null}
              <p>{tool.docs_markdown || "No additional documentation provided for this tool."}</p>
              <div className="flex flex-wrap gap-1.5 pt-1">
                <Badge variant="outline">network: {tool.network_policy}</Badge>
                <Badge variant="outline">output: {tool.output_format}</Badge>
              </div>
            </CardContent>
          </Card>
        </div>

        <Card className="min-h-[560px]">
          <CardHeader className="flex-row items-start justify-between space-y-0 border-b border-border/60">
            <div>
              <CardTitle>Execution output</CardTitle>
              <p className="mt-1 text-xs text-muted-foreground">
                {job ? `Job ${job.id.slice(0, 8)} · ${formatDate(job.created_at)}` : "Run the tool to capture output"}
              </p>
            </div>
            <div className="flex items-center gap-2">
              {job ? <JobStatusPill status={job.status} /> : null}
              {job && ["completed", "failed", "cancelled"].includes(job.status) ? (
                <>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() =>
                      downloadText(`sudodesk-${job.tool_id}-${job.id.slice(0, 8)}.json`, JSON.stringify(job, null, 2))
                    }
                  >
                    <Download className="size-3.5" /> JSON
                  </Button>
                  <div className="group relative">
                    <Button size="sm" variant="secondary">
                      <FileText className="size-3.5" /> Report
                    </Button>
                    <div className="absolute right-0 top-full z-20 hidden pt-1 group-hover:block">
                      <div className="panel min-w-[120px] p-1">
                        {["pdf", "json", "csv", "html"].map((format) => (
                          <button
                            key={format}
                            type="button"
                            onClick={() => void generateReport(format)}
                            className="block w-full rounded px-2 py-1.5 text-left text-[11px] uppercase text-muted-foreground hover:bg-white/5 hover:text-foreground"
                          >
                            {format}
                          </button>
                        ))}
                      </div>
                    </div>
                  </div>
                </>
              ) : null}
            </div>
          </CardHeader>

          {!activeJobId ? (
            <EmptyState
              icon={Terminal}
              title="No execution selected"
              description="Configure the tool and press Run job. Live status, logs and findings will appear here."
              action={
                <Button size="sm" variant="outline" onClick={() => void run()} disabled={!canRun || active}>
                  <Play className="size-3.5" /> Run now
                </Button>
              }
              className="py-24"
            />
          ) : (
            <CardContent className="space-y-4 pt-4">
              {active ? (
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between text-[10.5px] text-muted-foreground">
                    <span className="inline-flex items-center gap-1.5">
                      <Loader2 className="size-3 animate-spin text-primary" /> {job?.status}
                    </span>
                    <span>{job?.progress ?? 0}%</span>
                  </div>
                  <div className="h-1.5 overflow-hidden rounded-full bg-white/[0.06]">
                    <div className="h-full rounded-full bg-primary transition-all" style={{ width: `${job?.progress ?? 4}%` }} />
                  </div>
                </div>
              ) : null}

              {job?.error ? (
                <div className="rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-[11.5px] leading-relaxed text-red-300">
                  {job.error}
                </div>
              ) : null}

              <Tabs defaultValue="output">
                <TabsList>
                  <TabsTrigger value="output">Output</TabsTrigger>
                  <TabsTrigger value="findings">
                    Findings {job?.findings.length ? `(${job.findings.length})` : ""}
                  </TabsTrigger>
                  <TabsTrigger value="summary">Summary</TabsTrigger>
                  <TabsTrigger value="logs">Logs {logs?.items.length ? `(${logs.items.length})` : ""}</TabsTrigger>
                </TabsList>

                <TabsContent value="output">
                  {job?.output_text ? (
                    <>
                      <pre className="code-block max-h-[52vh] whitespace-pre-wrap">{job.output_text}</pre>
                      {job.output_truncated ? (
                        <p className="mt-2 text-[10.5px] text-amber-300">Output was truncated at the configured limit.</p>
                      ) : null}
                    </>
                  ) : (
                    <p className="rounded-lg border border-border/60 bg-surface/50 px-4 py-8 text-center text-xs text-muted-foreground">
                      {active ? "Waiting for the worker to produce output…" : "This job produced no text output."}
                    </p>
                  )}
                </TabsContent>

                <TabsContent value="findings">
                  <FindingsList findings={job?.findings ?? []} />
                </TabsContent>

                <TabsContent value="summary">
                  {job?.summary ? (
                    <pre className="code-block max-h-[46vh] whitespace-pre-wrap">{JSON.stringify(job.summary, null, 2)}</pre>
                  ) : (
                    <EmptyState icon={Braces} title="No structured summary" description="This execution did not return structured data." className="py-10" />
                  )}
                  {job ? (
                    <div className="mt-3 grid grid-cols-2 gap-2 text-[11px] text-muted-foreground sm:grid-cols-4">
                      <div className="rounded border border-border/60 bg-surface/40 p-2">
                        <p className="text-[9.5px] uppercase tracking-wide text-muted-foreground/60">Duration</p>
                        <p className="mt-0.5 text-foreground">{formatDuration(job.duration_ms)}</p>
                      </div>
                      <div className="rounded border border-border/60 bg-surface/40 p-2">
                        <p className="text-[9.5px] uppercase tracking-wide text-muted-foreground/60">Target</p>
                        <p className="mt-0.5 truncate font-mono text-foreground">{job.target ?? "local"}</p>
                      </div>
                      <div className="rounded border border-border/60 bg-surface/40 p-2">
                        <p className="text-[9.5px] uppercase tracking-wide text-muted-foreground/60">Findings</p>
                        <p className="mt-0.5 text-foreground">{job.findings.length}</p>
                      </div>
                      <div className="rounded border border-border/60 bg-surface/40 p-2">
                        <p className="text-[9.5px] uppercase tracking-wide text-muted-foreground/60">Output size</p>
                        <p className="mt-0.5 text-foreground">{formatBytes(job.output_text?.length ?? 0)}</p>
                      </div>
                    </div>
                  ) : null}
                </TabsContent>

                <TabsContent value="logs">
                  {logs?.items.length ? (
                    <div className="max-h-[46vh] space-y-1 overflow-y-auto pr-1">
                      {logs.items.map((log) => (
                        <div key={log.sequence} className="flex items-start gap-2.5 rounded border border-border/50 bg-surface/40 px-2.5 py-1.5 font-mono text-[10.5px]">
                          <span className="w-6 shrink-0 text-right text-muted-foreground/50">{log.sequence}</span>
                          <span
                            className={cn(
                              "w-12 shrink-0 uppercase",
                              log.level === "error" ? "text-red-400" : log.level === "warning" ? "text-amber-400" : "text-primary/70",
                            )}
                          >
                            {log.level}
                          </span>
                          <span className="text-muted-foreground">{log.message}</span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="py-8 text-center text-xs text-muted-foreground">No log entries yet.</p>
                  )}
                </TabsContent>
              </Tabs>
            </CardContent>
          )}
        </Card>
      </div>
    </div>
  );
}
