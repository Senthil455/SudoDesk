import { useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  ArrowUpRight,
  Boxes,
  CheckCircle2,
  ClipboardList,
  FileText,
  Play,
  ShieldCheck,
  Zap,
} from "lucide-react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip as ChartTooltip, XAxis, YAxis } from "recharts";
import { PageHeader, SectionHeader } from "@/components/layout/page-header";
import { StatCard, StatusDot } from "@/components/stat-card";
import { ToolCard } from "@/components/tool-card";
import { JobTable } from "@/components/job-widgets";
import { SearchDialog } from "@/components/layout/search-dialog";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/feedback";
import { ToolIcon } from "@/components/tool-icon";
import { useAuthStore } from "@/store/auth";
import { useDashboard } from "@/lib/queries";
import { cn, titleCase } from "@/lib/utils";

function SystemRow({ name, status, detail, latency }: { name: string; status: string; detail: string; latency: number | null }) {
  return (
    <div className="flex items-center gap-3 rounded-md border border-border/60 bg-surface/50 px-3 py-2.5">
      <StatusDot status={status} />
      <div className="min-w-0 flex-1">
        <p className="text-[11.5px] font-medium capitalize">{name}</p>
        <p className="truncate text-[10.5px] text-muted-foreground/80">{detail || status}</p>
      </div>
      {latency !== null ? <span className="shrink-0 font-mono text-[10px] text-muted-foreground">{latency}ms</span> : null}
      <Badge variant={status === "healthy" ? "success" : status === "degraded" ? "warning" : "danger"}>{status}</Badge>
    </div>
  );
}

export default function DashboardPage() {
  const { data, isLoading, isError, error, refetch } = useDashboard();
  const [quickOpen, setQuickOpen] = useState(false);
  const user = useAuthStore((state) => state.user);
  const firstName = (data?.welcome_name || user?.full_name || "Operator").split(" ")[0];

  if (isError) {
    return (
      <ErrorState
        title="Dashboard unavailable"
        description={error instanceof Error ? error.message : "The overview could not be loaded."}
        onRetry={() => refetch()}
      />
    );
  }

  const stats = data?.stats;
  const system = data?.system;
  const services = system ? [system.database, system.redis, system.worker, system.terminal] : [];
  const quickTools = (data?.favorite_tools?.length ? data.favorite_tools : []).slice(0, 3);

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Security operations"
        title={`Welcome to SudoDesk, ${firstName}`}
        description="Your unified cybersecurity workspace. Every number below is read live from the SudoDesk backend."
        actions={
          <>
            <Button onClick={() => setQuickOpen(true)}>
              <Zap className="size-4" /> Quick launch
            </Button>
            <Button variant="outline" asChild>
              <Link to="/tools">
                <Boxes className="size-4" /> Browse tools
              </Link>
            </Button>
          </>
        }
      />

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="Available tools" value={stats?.available_tools ?? 0} loading={isLoading} icon={ShieldCheck} tone="primary" hint={`${stats?.total_tools ?? 0} registered in the catalog`} />
        <StatCard label="Running jobs" value={stats?.running_jobs ?? 0} loading={isLoading} icon={Activity} tone={stats?.running_jobs ? "warning" : "default"} hint="Queued, initializing or executing now" />
        <StatCard label="Completed jobs" value={stats?.completed_jobs ?? 0} loading={isLoading} icon={CheckCircle2} hint={`${stats?.failed_jobs ?? 0} failed executions recorded`} />
        <StatCard label="Saved reports" value={stats?.reports ?? 0} loading={isLoading} icon={FileText} hint="PDF, JSON, CSV and HTML artifacts" />
      </div>

      <div className="grid gap-4 xl:grid-cols-[1.6fr_1fr]">
        <Card>
          <CardHeader className="flex-row items-center justify-between space-y-0">
            <div>
              <CardTitle>Execution activity</CardTitle>
              <p className="mt-1 text-xs text-muted-foreground">Jobs completed and failed over the last 7 days.</p>
            </div>
            <Badge variant="outline">Live</Badge>
          </CardHeader>
          <CardContent>
            {isLoading ? (
              <Skeleton className="h-56 w-full" />
            ) : data && data.activity_series.length ? (
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.activity_series} barGap={4} margin={{ top: 4, right: 8, left: -24, bottom: 0 }}>
                    <CartesianGrid stroke="hsl(215 22% 17%)" strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="date" tick={{ fill: "#94A3B8", fontSize: 10 }} axisLine={false} tickLine={false} tickFormatter={(value: string) => value.slice(5)} />
                    <YAxis tick={{ fill: "#94A3B8", fontSize: 10 }} axisLine={false} tickLine={false} allowDecimals={false} />
                    <ChartTooltip
                      contentStyle={{ background: "#0E141C", border: "1px solid #22303f", borderRadius: 8, fontSize: 12 }}
                      labelStyle={{ color: "#F1F5F9" }}
                      cursor={{ fill: "rgba(255,255,255,0.03)" }}
                    />
                    <Bar dataKey="completed" name="Completed" fill="#00E599" radius={[3, 3, 0, 0]} maxBarSize={26} />
                    <Bar dataKey="failed" name="Failed" fill="#EF4444" radius={[3, 3, 0, 0]} maxBarSize={26} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            ) : (
              <EmptyState
                icon={Activity}
                title="No execution history yet"
                description="Run your first tool and the activity chart will populate with real job outcomes."
                action={
                  <Button size="sm" variant="outline" asChild>
                    <Link to="/tools">Open tool registry</Link>
                  </Button>
                }
              />
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center justify-between">
              <CardTitle>System status</CardTitle>
              {system ? (
                <Badge
                  variant={
                    system.status === "healthy"
                      ? "success"
                      : system.status === "degraded"
                        ? "warning"
                        : "danger"
                  }
                >
                  {system.status}
                </Badge>
              ) : null}
            </div>
            <p className="text-xs text-muted-foreground">
              {system ? `${titleCase(system.environment)} · v${system.version}` : "Checking dependencies…"}
            </p>
          </CardHeader>
          <CardContent className="space-y-2">
            {isLoading ? (
              Array.from({ length: 4 }).map((_, index) => <Skeleton key={index} className="h-12 w-full" />)
            ) : (
              services.map((service) => (
                <SystemRow
                  key={service.name}
                  name={service.name}
                  status={service.status}
                  detail={service.detail}
                  latency={service.latency_ms}
                />
              ))
            )}
            {system ? (
              <div className="mt-3 rounded-md border border-border/60 bg-surface/40 px-3 py-2 text-[11px] text-muted-foreground">
                <div className="flex items-center justify-between">
                  <span>Tool availability</span>
                  <span className="font-mono text-foreground">
                    {system.tools.available ?? 0}/{system.tools.total ?? 0}
                  </span>
                </div>
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  <Badge variant="success">{system.tools.available ?? 0} available</Badge>
                  <Badge variant="danger">{system.tools.unavailable ?? 0} unavailable</Badge>
                  <Badge variant="warning">{system.tools.planned ?? 0} planned</Badge>
                  {(system.tools.disabled ?? 0) > 0 ? (
                    <Badge variant="secondary">{system.tools.disabled} disabled</Badge>
                  ) : null}
                </div>
              </div>
            ) : null}
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-[1.6fr_1fr]">
        <Card>
          <CardHeader className="flex-row items-center justify-between space-y-0">
            <div>
              <CardTitle>Recent activity</CardTitle>
              <p className="mt-1 text-xs text-muted-foreground">Your latest tool executions and their outcomes.</p>
            </div>
            <Button variant="ghost" size="sm" asChild>
              <Link to="/activity">
                View all <ArrowUpRight className="size-3.5" />
              </Link>
            </Button>
          </CardHeader>
          <CardContent className="px-0 pb-0">
            <JobTable jobs={data?.recent_jobs.slice(0, 6)} loading={isLoading} />
          </CardContent>
        </Card>

        <div className="space-y-4">
          <Card>
            <CardHeader className="flex-row items-center justify-between space-y-0">
              <CardTitle>Quick access</CardTitle>
              <Button variant="ghost" size="sm" asChild>
                <Link to="/favorites">Favorites</Link>
              </Button>
            </CardHeader>
            <CardContent className="space-y-2">
              {isLoading ? (
                Array.from({ length: 3 }).map((_, index) => <Skeleton key={index} className="h-14 w-full" />)
              ) : quickTools.length ? (
                quickTools.map((tool) => (
                  <Link
                    key={tool.id}
                    to={tool.launch_route ?? `/tools/${tool.id}`}
                    className="flex items-center gap-3 rounded-md border border-border/60 bg-surface/50 px-3 py-2.5 transition-colors hover:border-primary/30 hover:bg-primary/5"
                  >
                    <span className="grid size-8 place-items-center rounded-md border border-border/70 bg-background text-primary">
                      <ToolIcon name={tool.icon} className="size-4" />
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-[12px] font-medium">{tool.name}</span>
                      <span className="block truncate text-[10.5px] text-muted-foreground">{tool.category_name}</span>
                    </span>
                    <Play className="size-3.5 text-muted-foreground" />
                  </Link>
                ))
              ) : (
                <EmptyState
                  icon={ClipboardList}
                  title="No favorites yet"
                  description="Star tools in the registry for one-click access here."
                  action={
                    <Button size="sm" variant="outline" asChild>
                      <Link to="/tools">Find tools</Link>
                    </Button>
                  }
                  className="py-8"
                />
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Policy in effect</CardTitle>
              <p className="text-xs text-muted-foreground">Server-enforced execution guardrails.</p>
            </CardHeader>
            <CardContent className="space-y-2 text-[11px] text-muted-foreground">
              <p className="flex items-start gap-2">
                <ShieldCheck className="mt-0.5 size-3.5 shrink-0 text-primary" />
                Active scans are restricted to loopback, private and explicitly authorized targets.
              </p>
              <p className="flex items-start gap-2">
                <ShieldCheck className="mt-0.5 size-3.5 shrink-0 text-primary" />
                Tool arguments are validated against an allowlist; no raw shell execution is exposed.
              </p>
              <p className="flex items-start gap-2">
                <ShieldCheck className="mt-0.5 size-3.5 shrink-0 text-primary" />
                Every job, report and terminal action is recorded in the audit log.
              </p>
            </CardContent>
          </Card>
        </div>
      </div>

      <section className="space-y-3">
        <SectionHeader
          title="Tool categories"
          description="Eight security domains, one workspace."
          action={
            <Button variant="ghost" size="sm" asChild>
              <Link to="/tools">All tools <ArrowUpRight className="size-3.5" /></Link>
            </Button>
          }
        />
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {(data?.categories ?? []).map((category) => (
            <Link
              key={category.slug}
              to={`/category/${category.slug}`}
              className="panel group p-4 transition-colors hover:border-primary/30 hover:bg-primary/[0.03]"
            >
              <div className="flex items-start justify-between">
                <span className="grid size-9 place-items-center rounded-lg border border-border/70 bg-surface text-primary">
                  <ToolIcon name={category.icon} className="size-4" />
                </span>
                <span className={cn("font-mono text-[11px]", category.available_count > 0 ? "text-primary" : "text-muted-foreground")}>
                  {category.available_count}/{category.tool_count}
                </span>
              </div>
              <p className="mt-3 text-[13px] font-medium group-hover:text-primary">{category.name}</p>
              <p className="mt-1 line-clamp-2 text-[11px] leading-relaxed text-muted-foreground">{category.description}</p>
            </Link>
          ))}
          {isLoading
            ? Array.from({ length: 4 }).map((_, index) => <Skeleton key={index} className="h-[126px] w-full" />)
            : null}
        </div>
      </section>

      {quickTools.length ? (
        <section className="space-y-3">
          <SectionHeader title="Favorite tools" description="Your starred workspaces." />
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {quickTools.map((tool) => (
              <ToolCard key={tool.id} tool={tool} compact />
            ))}
          </div>
        </section>
      ) : null}

      <SearchDialog open={quickOpen} onOpenChange={setQuickOpen} quickLaunch />
    </div>
  );
}
