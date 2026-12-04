import { Link } from "react-router-dom";
import {
  Activity,
  ArrowUpRight,
  FileClock,
  FileText,
  ServerCog,
  ShieldCheck,
  TerminalSquare,
  Users,
  Wrench,
} from "lucide-react";
import { PageHeader } from "@/components/layout/page-header";
import { AdminBadge, AdminSection, AdminTabs } from "@/features/admin/admin-layout";
import { StatCard } from "@/components/stat-card";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/feedback";
import { useAdminAudit, useAdminStats, useAdminSystem } from "@/lib/queries";
import { formatDate, relativeTime } from "@/lib/utils";

const links = [
  { href: "/admin/users", label: "User management", description: "Roles, activation and account activity.", icon: Users },
  { href: "/admin/tools", label: "Tool management", description: "Enable or disable catalog entries.", icon: Wrench },
  { href: "/admin/system", label: "System monitoring", description: "Services, resources and configuration.", icon: ServerCog },
  { href: "/admin/audit", label: "Audit log", description: "Every privileged action, recorded.", icon: FileClock },
];

export default function AdminDashboard() {
  const stats = useAdminStats();
  const system = useAdminSystem();
  const audit = useAdminAudit({ page: 1 });

  if (stats.isError) {
    return (
      <ErrorState
        title="Admin statistics unavailable"
        description={stats.error instanceof Error ? stats.error.message : "Could not load administrator data."}
        onRetry={() => stats.refetch()}
      />
    );
  }

  return (
    <AdminSection>
      <PageHeader
        eyebrow="Administration"
        title="Admin console"
        description="Platform-wide visibility and controls. Every administrative action is written to the audit log."
        actions={<AdminBadge />}
      />
      <AdminTabs />

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="Users" value={stats.data?.users_total ?? 0} icon={Users} loading={stats.isLoading} hint={`${stats.data?.admins ?? 0} administrators`} />
        <StatCard label="Jobs" value={stats.data?.jobs_total ?? 0} icon={Activity} loading={stats.isLoading} hint={`${stats.data?.jobs_running ?? 0} running · ${stats.data?.jobs_failed ?? 0} failed`} />
        <StatCard label="Reports" value={stats.data?.reports_total ?? 0} icon={FileText} loading={stats.isLoading} hint="Stored artifacts" />
        <StatCard label="Active terminals" value={stats.data?.active_terminal_sessions ?? 0} icon={TerminalSquare} loading={stats.isLoading} hint={`${stats.data?.tools_available ?? 0} tools available`} />
      </div>

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {links.map((link) => (
          <Link key={link.href} to={link.href} className="panel group p-4 transition-colors hover:border-primary/30">
            <span className="grid size-9 place-items-center rounded-lg border border-border/70 bg-surface text-primary">
              <link.icon className="size-4" />
            </span>
            <p className="mt-3 flex items-center gap-1 text-[13px] font-medium group-hover:text-primary">
              {link.label} <ArrowUpRight className="size-3 opacity-0 transition-opacity group-hover:opacity-100" />
            </p>
            <p className="mt-1 text-[11px] leading-relaxed text-muted-foreground">{link.description}</p>
          </Link>
        ))}
      </div>

      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader className="flex-row items-center justify-between space-y-0">
            <div>
              <CardTitle>Service health</CardTitle>
              <p className="mt-1 text-xs text-muted-foreground">Live dependency probes.</p>
            </div>
            <Button variant="ghost" size="sm" asChild>
              <Link to="/admin/system">Details</Link>
            </Button>
          </CardHeader>
          <CardContent className="space-y-2">
            {system.isLoading ? (
              Array.from({ length: 4 }).map((_, index) => <Skeleton key={index} className="h-11 w-full" />)
            ) : system.data?.services.length ? (
              system.data.services.map((service) => (
                <div key={service.name} className="flex items-center gap-2 rounded-md border border-border/60 bg-surface/40 px-3 py-2">
                  <span className="text-[11.5px] capitalize">{service.name}</span>
                  <span className="ml-auto text-[10px] text-muted-foreground">{service.detail}</span>
                  <Badge variant={service.status === "healthy" ? "success" : "danger"}>{service.status}</Badge>
                </div>
              ))
            ) : (
              <p className="text-xs text-muted-foreground">No service data reported.</p>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex-row items-center justify-between space-y-0">
            <div>
              <CardTitle>Recent audit events</CardTitle>
              <p className="mt-1 text-xs text-muted-foreground">Latest privileged actions across the platform.</p>
            </div>
            <Button variant="ghost" size="sm" asChild>
              <Link to="/admin/audit">View all</Link>
            </Button>
          </CardHeader>
          <CardContent className="space-y-1.5">
            {audit.isLoading ? (
              Array.from({ length: 5 }).map((_, index) => <Skeleton key={index} className="h-10 w-full" />)
            ) : audit.data?.items.length ? (
              audit.data.items.slice(0, 6).map((event) => (
                <div key={event.id} className="flex items-center gap-2 rounded-md border border-border/60 bg-surface/40 px-2.5 py-1.5 text-[11px]">
                  <ShieldCheck className="size-3.5 text-primary" />
                  <span className="font-mono text-[10.5px]">{event.action}</span>
                  <span className="truncate text-muted-foreground">{event.user_email ?? "system"}</span>
                  <span className="ml-auto shrink-0 text-[10px] text-muted-foreground/70">{relativeTime(event.created_at)}</span>
                </div>
              ))
            ) : (
              <EmptyState icon={FileClock} title="No audit events" description="Privileged actions will appear here." className="py-8" />
            )}
          </CardContent>
        </Card>
      </div>

      {system.data ? (
        <p className="rounded-lg border border-border/60 bg-surface/40 px-4 py-3 text-[10.5px] text-muted-foreground">
          Environment <span className="font-mono text-foreground">{system.data.environment}</span> · version{" "}
          <span className="font-mono text-foreground">{system.data.version}</span> · checked {formatDate(system.data.checked_at)} ·{" "}
          {system.data.worker_capabilities.length} worker capabilities detected.
        </p>
      ) : null}
    </AdminSection>
  );
}
