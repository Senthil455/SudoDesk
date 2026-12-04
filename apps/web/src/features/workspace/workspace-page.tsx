import { Link } from "react-router-dom";
import { ArrowUpRight, Boxes, Star, TerminalSquare, Zap } from "lucide-react";
import { PageHeader } from "@/components/layout/page-header";
import { StatCard } from "@/components/stat-card";
import { ToolCard } from "@/components/tool-card";
import { JobTable } from "@/components/job-widgets";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/feedback";
import { useAuthStore } from "@/store/auth";
import { useDashboard, useFavorites } from "@/lib/queries";

export default function WorkspacePage() {
  const user = useAuthStore((state) => state.user);
  const dashboard = useDashboard();
  const favorites = useFavorites();

  if (dashboard.isError) {
    return (
      <ErrorState
        title="Workspace unavailable"
        description={dashboard.error instanceof Error ? dashboard.error.message : "Could not load your workspace."}
        onRetry={() => dashboard.refetch()}
      />
    );
  }

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Personal workspace"
        title={`${user?.full_name ?? "Operator"}'s desk`}
        description="Your shortcuts, recent executions and saved reports in one place."
        actions={
          <>
            <Button variant="outline" asChild>
              <Link to="/terminal">
                <TerminalSquare className="size-4" /> Terminal
              </Link>
            </Button>
            <Button asChild>
              <Link to="/tools">
                <Zap className="size-4" /> Launch a tool
              </Link>
            </Button>
          </>
        }
      />

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="Favorite tools" value={favorites.data?.length ?? 0} icon={Star} loading={favorites.isLoading} hint="Starred workspaces" />
        <StatCard label="Running jobs" value={dashboard.data?.stats.running_jobs ?? 0} icon={Boxes} loading={dashboard.isLoading} hint="Currently executing" />
        <StatCard label="Completed" value={dashboard.data?.stats.completed_jobs ?? 0} icon={Boxes} loading={dashboard.isLoading} hint="Finished successfully" />
        <StatCard label="Reports" value={dashboard.data?.stats.reports ?? 0} icon={Boxes} loading={dashboard.isLoading} hint="Stored artifacts" />
      </div>

      <div className="grid gap-4 xl:grid-cols-[1.5fr_1fr]">
        <Card>
          <CardHeader className="flex-row items-center justify-between space-y-0">
            <div>
              <CardTitle>Recent executions</CardTitle>
              <p className="mt-1 text-xs text-muted-foreground">The last jobs you launched.</p>
            </div>
            <Button variant="ghost" size="sm" asChild>
              <Link to="/jobs">
                All jobs <ArrowUpRight className="size-3.5" />
              </Link>
            </Button>
          </CardHeader>
          <CardContent className="px-0 pb-0">
            <JobTable jobs={dashboard.data?.recent_jobs.slice(0, 5)} loading={dashboard.isLoading} />
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex-row items-center justify-between space-y-0">
            <CardTitle>Pinned tools</CardTitle>
            <Button variant="ghost" size="sm" asChild>
              <Link to="/favorites">Manage</Link>
            </Button>
          </CardHeader>
          <CardContent className="space-y-2">
            {favorites.isLoading ? (
              Array.from({ length: 3 }).map((_, index) => <Skeleton key={index} className="h-14 w-full" />)
            ) : favorites.data?.length ? (
              favorites.data.slice(0, 5).map((tool) => (
                <Link
                  key={tool.id}
                  to={tool.launch_route ?? `/tools/${tool.id}`}
                  className="flex items-center justify-between rounded-md border border-border/60 bg-surface/50 px-3 py-2 text-[12px] transition-colors hover:border-primary/30"
                >
                  <span className="truncate">{tool.name}</span>
                  <span className="text-[10px] text-muted-foreground">{tool.category_name}</span>
                </Link>
              ))
            ) : (
              <EmptyState
                icon={Star}
                title="No pinned tools"
                description="Star tools in the registry to keep them one click away."
                action={
                  <Button size="sm" variant="outline" asChild>
                    <Link to="/tools">Browse tools</Link>
                  </Button>
                }
                className="py-8"
              />
            )}
          </CardContent>
        </Card>
      </div>

      {favorites.data?.length ? (
        <section className="space-y-3">
          <h2 className="text-sm font-semibold">Favorite workspaces</h2>
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {favorites.data.slice(0, 6).map((tool) => (
              <ToolCard key={tool.id} tool={tool} compact />
            ))}
          </div>
        </section>
      ) : null}
    </div>
  );
}
