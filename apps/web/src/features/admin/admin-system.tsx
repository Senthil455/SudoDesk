import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Cpu, HardDrive, MemoryStick, Save, ServerCog, Workflow } from "lucide-react";
import { PageHeader } from "@/components/layout/page-header";
import { AdminBadge, AdminSection, AdminTabs } from "@/features/admin/admin-layout";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { ErrorState, Skeleton } from "@/components/ui/feedback";
import { api, ApiError } from "@/lib/api";
import { useAdminConfig, useAdminSystem } from "@/lib/queries";
import { formatDate, formatDuration } from "@/lib/utils";
import type { SystemConfig } from "@/types";

function Meter({ label, value, detail, icon: Icon }: { label: string; value: number; detail: string; icon: typeof Cpu }) {
  const tone = value >= 90 ? "bg-red-400" : value >= 75 ? "bg-amber-400" : "bg-primary";
  return (
    <div className="rounded-lg border border-border/60 bg-surface/40 p-3">
      <div className="flex items-center gap-2 text-[11px] text-muted-foreground">
        <Icon className="size-3.5" />
        {label}
        <span className="ml-auto font-mono text-foreground">{value}%</span>
      </div>
      <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-white/[0.06]">
        <div className={`h-full rounded-full ${tone}`} style={{ width: `${Math.min(value, 100)}%` }} />
      </div>
      <p className="mt-1.5 text-[10px] text-muted-foreground">{detail}</p>
    </div>
  );
}

function ConfigEditor({ row }: { row: SystemConfig }) {
  const client = useQueryClient();
  const [value, setValue] = useState(typeof row.value === "object" ? JSON.stringify(row.value, null, 2) : String(row.value));
  const [saving, setSaving] = useState(false);

  async function save() {
    setSaving(true);
    try {
      let parsed: unknown = value;
      try {
        parsed = JSON.parse(value);
      } catch {
        parsed = value;
      }
      await api.put(`/admin/config/${row.key}`, { value: parsed });
      await client.invalidateQueries({ queryKey: ["admin"] });
      toast.success(`${row.key} updated`);
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Could not update this setting");
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="rounded-md border border-border/60 bg-surface/40 p-2.5">
      <div className="flex items-center gap-2">
        <p className="font-mono text-[10.5px] text-foreground">{row.key}</p>
        <span className="text-[9.5px] text-muted-foreground/60">{formatDate(row.updated_at, false)}</span>
      </div>
      <p className="mt-0.5 text-[10px] leading-relaxed text-muted-foreground">{row.description || "Server configuration value."}</p>
      <div className="mt-2 flex gap-2">
        <Input value={value} onChange={(event) => setValue(event.target.value)} className="h-7 font-mono text-[10.5px]" aria-label={`Value for ${row.key}`} />
        <Button size="sm" variant="outline" loading={saving} onClick={() => void save()}>
          <Save className="size-3" />
        </Button>
      </div>
    </div>
  );
}

export default function AdminSystem() {
  const system = useAdminSystem();
  const config = useAdminConfig();

  if (system.isError) {
    return (
      <ErrorState
        title="System monitoring unavailable"
        description={system.error instanceof Error ? system.error.message : "Could not load system status."}
        onRetry={() => system.refetch()}
      />
    );
  }

  const resources = system.data?.resources;
  const uptime = resources ? formatDuration(resources.uptime_seconds * 1000) : "—";

  return (
    <AdminSection>
      <PageHeader
        eyebrow="Administration"
        title="System monitoring"
        description="Live service health, resource usage, worker capabilities and server-side configuration."
        actions={<AdminBadge />}
      />
      <AdminTabs />

      {system.isLoading ? (
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {Array.from({ length: 4 }).map((_, index) => <Skeleton key={index} className="h-28 w-full" />)}
        </div>
      ) : resources ? (
        <>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <Meter label="CPU" value={resources.cpu_percent} icon={Cpu} detail={`${resources.process_count} processes`} />
            <Meter label="Memory" value={resources.memory_percent} icon={MemoryStick} detail={`${Math.round(resources.memory_used_mb)} / ${Math.round(resources.memory_total_mb)} MB`} />
            <Meter label="Disk" value={resources.disk_percent} icon={HardDrive} detail={`${resources.disk_used_gb} / ${resources.disk_total_gb} GB`} />
            <div className="rounded-lg border border-border/60 bg-surface/40 p-3">
              <div className="flex items-center gap-2 text-[11px] text-muted-foreground">
                <ServerCog className="size-3.5" /> Uptime
              </div>
              <p className="mt-2 text-sm font-medium">{uptime}</p>
              <p className="mt-1.5 text-[10px] text-muted-foreground">
                Load {resources.load_average.map((load) => load.toFixed(2)).join(" · ") || "—"}
              </p>
            </div>
          </div>

          <div className="grid gap-4 xl:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle>Services and workers</CardTitle>
              </CardHeader>
              <CardContent className="grid gap-2 sm:grid-cols-2">
                {system.data?.services.map((service) => (
                  <div key={service.name} className="rounded-md border border-border/60 bg-surface/40 px-3 py-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11.5px] capitalize">{service.name}</span>
                      <Badge variant={service.status === "healthy" ? "success" : "danger"}>{service.status}</Badge>
                    </div>
                    <p className="mt-0.5 truncate text-[10px] text-muted-foreground">{service.detail || "No detail"}</p>
                  </div>
                ))}
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="inline-flex items-center gap-2">
                  <Workflow className="size-4 text-primary" /> Worker capabilities
                </CardTitle>
                <p className="text-xs text-muted-foreground">Tools the worker can execute in this environment.</p>
              </CardHeader>
              <CardContent className="flex flex-wrap gap-1.5">
                {system.data?.worker_capabilities.length ? (
                  system.data.worker_capabilities.map((capability) => (
                    <span key={capability} className="rounded border border-primary/20 bg-primary/[0.06] px-2 py-0.5 font-mono text-[10px] text-primary/90">
                      {capability}
                    </span>
                  ))
                ) : (
                  <p className="text-xs text-muted-foreground">No capabilities reported by the worker.</p>
                )}
                <p className="mt-2 w-full text-[10.5px] leading-relaxed text-muted-foreground">
                  Active jobs: {system.data?.active_jobs ?? 0} · active terminals: {system.data?.active_terminal_sessions ?? 0} · checked{" "}
                  {system.data ? formatDate(system.data.checked_at) : "—"}
                </p>
              </CardContent>
            </Card>
          </div>

          <Card>
            <CardHeader>
              <CardTitle>Tool availability matrix</CardTitle>
              <p className="text-xs text-muted-foreground">Raw status reported by the registry and worker.</p>
            </CardHeader>
            <CardContent className="flex flex-wrap gap-1.5">
              {system.data?.tools.map((tool, index) => {
                const id = String(tool.id ?? tool.name ?? index);
                const available = Boolean(tool.available);
                return (
                  <span
                    key={id}
                    className={`rounded border px-2 py-0.5 font-mono text-[10px] ${
                      available ? "border-emerald-500/25 bg-emerald-500/[0.06] text-emerald-300" : "border-border/60 bg-surface/40 text-muted-foreground"
                    }`}
                  >
                    {String(tool.name ?? tool.id ?? "tool")} · {String(tool.status ?? (available ? "available" : "unavailable"))}
                  </span>
                );
              })}
            </CardContent>
          </Card>
        </>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle>System configuration</CardTitle>
          <p className="text-xs text-muted-foreground">
            Changes are validated server-side and recorded in the audit log. Values are JSON when not plain text.
          </p>
        </CardHeader>
        <CardContent className="grid gap-2 md:grid-cols-2">
          {config.isLoading ? (
            Array.from({ length: 4 }).map((_, index) => <Skeleton key={index} className="h-20 w-full" />)
          ) : config.data?.length ? (
            config.data.map((row) => <ConfigEditor key={row.key} row={row} />)
          ) : (
            <p className="text-xs text-muted-foreground">No editable configuration values are exposed.</p>
          )}
        </CardContent>
      </Card>
    </AdminSection>
  );
}
