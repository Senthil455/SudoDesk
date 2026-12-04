import { useMemo, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Power, Search } from "lucide-react";
import { PageHeader } from "@/components/layout/page-header";
import { AdminBadge, AdminSection, AdminTabs } from "@/features/admin/admin-layout";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { ToolIcon } from "@/components/tool-icon";
import { ErrorState, Skeleton } from "@/components/ui/feedback";
import { api, ApiError } from "@/lib/api";
import { useAdminTools } from "@/lib/queries";

export default function AdminTools() {
  const { data, isLoading, isError, error, refetch } = useAdminTools();
  const client = useQueryClient();
  const [search, setSearch] = useState("");
  const [pending, setPending] = useState<string | null>(null);

  const filtered = useMemo(
    () => (data ?? []).filter((tool) => `${tool.name} ${tool.category_name} ${tool.description}`.toLowerCase().includes(search.toLowerCase())),
    [data, search],
  );

  const counts = useMemo(() => {
    const totals: Record<string, number> = {
      available: 0,
      unavailable: 0,
      planned: 0,
      disabled: 0,
    };
    for (const tool of data ?? []) totals[tool.status] += 1;
    return totals;
  }, [data]);

  async function toggle(toolId: string, enabled: boolean) {
    setPending(toolId);
    try {
      await api.patch(`/admin/tools/${toolId}`, { enabled });
      await client.invalidateQueries({ queryKey: ["admin"] });
      await client.invalidateQueries({ queryKey: ["tools"] });
      toast.success(enabled ? "Tool enabled" : "Tool disabled");
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : "Could not update the tool");
    } finally {
      setPending(null);
    }
  }

  return (
    <AdminSection>
      <PageHeader
        eyebrow="Administration"
        title="Tool management"
        description="Control which catalog entries are executable. Availability still depends on the worker's real binaries and runtimes."
        actions={<AdminBadge />}
      />
      <AdminTabs />

      <div className="panel flex flex-wrap items-center gap-3 p-3">
        <div className="relative min-w-[220px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search tools…" className="pl-9" aria-label="Search tools" />
        </div>
        {data ? (
          <div className="ml-auto flex flex-wrap items-center gap-1.5">
            <Badge variant="success">{counts.available} available</Badge>
            <Badge variant="danger">{counts.unavailable} unavailable</Badge>
            <Badge variant="warning">{counts.planned} planned</Badge>
            {counts.disabled ? <Badge variant="secondary">{counts.disabled} disabled</Badge> : null}
            <Badge variant="outline">{data.length} registered</Badge>
          </div>
        ) : null}
      </div>

      {isError ? (
        <ErrorState title="Tool registry unavailable" description={error instanceof Error ? error.message : "Could not load tools."} onRetry={() => refetch()} />
      ) : isLoading ? (
        <div className="panel space-y-2 p-4">
          {Array.from({ length: 8 }).map((_, index) => <Skeleton key={index} className="h-14 w-full" />)}
        </div>
      ) : (
        <div className="space-y-2">
          {filtered.map((tool) => (
            <div key={tool.id} className="panel flex flex-wrap items-center gap-3 p-3">
              <span className="grid size-9 shrink-0 place-items-center rounded-lg border border-border/70 bg-surface text-primary">
                <ToolIcon name={tool.icon} className="size-4" />
              </span>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <p className="text-[12.5px] font-medium">{tool.name}</p>
                  <StatusBadge status={tool.status} />
                  <Badge variant="outline">{tool.runtime}</Badge>
                  {!tool.enabled ? <Badge variant="danger">disabled</Badge> : null}
                </div>
                <p className="mt-0.5 line-clamp-1 text-[10.5px] text-muted-foreground">
                  {tool.category_name} · {tool.availability_reason || tool.description}
                </p>
              </div>
              <Button
                variant={tool.enabled ? "outline" : "default"}
                size="sm"
                loading={pending === tool.id}
                onClick={() => void toggle(tool.id, !tool.enabled)}
              >
                <Power className="size-3.5" /> {tool.enabled ? "Disable" : "Enable"}
              </Button>
            </div>
          ))}
          {filtered.length === 0 ? <p className="py-10 text-center text-xs text-muted-foreground">No tools match the search.</p> : null}
        </div>
      )}

      <p className="rounded-lg border border-border/60 bg-surface/40 px-4 py-3 text-[10.5px] leading-relaxed text-muted-foreground">
        Disabling a tool hides execution from every user but preserves historical jobs and reports. Installing a tool's
        binary or runtime happens at the container image level, not through this interface.
      </p>
    </AdminSection>
  );
}
