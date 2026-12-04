import { useMemo, useState } from "react";
import { useSearchParams, Link } from "react-router-dom";
import { Boxes, LayoutGrid, List, Search, Star } from "lucide-react";
import { PageHeader } from "@/components/layout/page-header";
import { ToolCard } from "@/components/tool-card";
import { ToolIcon } from "@/components/tool-icon";
import { Button } from "@/components/ui/button";
import { Input, Select } from "@/components/ui/input";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/feedback";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";
import { useCategories, useTools } from "@/lib/queries";
import { useDebounced } from "@/hooks/use-debounced";
import { cn } from "@/lib/utils";
import type { ToolStatus } from "@/types";

export default function ToolsPage() {
  const [params, setParams] = useSearchParams();
  const [view, setView] = useState<"grid" | "list">("grid");
  const [search, setSearch] = useState(params.get("search") ?? "");
  const [category, setCategory] = useState(params.get("category") ?? "");
  const [status, setStatus] = useState<ToolStatus | "">(
    (params.get("status") as ToolStatus | null) ?? "",
  );
  const debounced = useDebounced(search, 250);
  const { data: categories } = useCategories();
  const { data: tools, isLoading, isError, error, refetch } = useTools({
    search: debounced || undefined,
    category: category || undefined,
  });

  const sorted = useMemo(() => {
    const order = { available: 0, unavailable: 1, planned: 2, disabled: 3 } as Record<string, number>;
    return [...(tools ?? [])].sort((a, b) => (order[a.status] ?? 9) - (order[b.status] ?? 9) || a.name.localeCompare(b.name));
  }, [tools]);

  const counts = useMemo(() => {
    const totals: Record<ToolStatus, number> = {
      available: 0,
      unavailable: 0,
      planned: 0,
      disabled: 0,
    };
    for (const tool of sorted) totals[tool.status] += 1;
    return totals;
  }, [sorted]);

  const filtered = useMemo(
    () => (status ? sorted.filter((tool) => tool.status === status) : sorted),
    [sorted, status],
  );

  function updateParam(key: string, value: string) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next, { replace: true });
  }

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Registry"
        title="All tools"
        description="Every tool is registered by the backend with its real availability. Planned integrations and tools missing worker binaries are labelled honestly."
        actions={
          <div className="flex rounded-md border border-border/70 p-0.5">
            <Button variant={view === "grid" ? "secondary" : "ghost"} size="icon-sm" onClick={() => setView("grid")} aria-label="Grid view">
              <LayoutGrid className="size-3.5" />
            </Button>
            <Button variant={view === "list" ? "secondary" : "ghost"} size="icon-sm" onClick={() => setView("list")} aria-label="List view">
              <List className="size-3.5" />
            </Button>
          </div>
        }
      />

      <div className="panel flex flex-col gap-3 p-3 sm:flex-row sm:items-center">
        <div className="relative min-w-0 flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={search}
            onChange={(event) => {
              setSearch(event.target.value);
              updateParam("search", event.target.value);
            }}
            placeholder="Search by name, capability or tag…"
            className="pl-9"
            aria-label="Search tools"
          />
        </div>
        <div className="flex items-center gap-2">
          <Select
            value={category}
            onChange={(event) => {
              setCategory(event.target.value);
              updateParam("category", event.target.value);
            }}
            aria-label="Filter by category"
            className="w-[190px]"
          >
            <option value="">All categories</option>
            {(categories ?? []).map((item) => (
              <option key={item.slug} value={item.slug}>
                {item.name} ({item.available_count}/{item.tool_count})
              </option>
            ))}
          </Select>
          <Select
            value={status}
            onChange={(event) => {
              setStatus(event.target.value as ToolStatus | "");
              updateParam("status", event.target.value);
            }}
            aria-label="Filter by availability"
            className="w-[185px]"
          >
            <option value="">All statuses</option>
            <option value="available">Available ({counts.available})</option>
            <option value="unavailable">Unavailable ({counts.unavailable})</option>
            <option value="planned">Planned ({counts.planned})</option>
            <option value="disabled">Disabled ({counts.disabled})</option>
          </Select>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          onClick={() => {
            setCategory("");
            updateParam("category", "");
          }}
          className={cn(
            "rounded-full border px-3 py-1 text-[11px] font-medium transition-colors",
            !category ? "border-primary/40 bg-primary/10 text-primary" : "border-border/70 text-muted-foreground hover:text-foreground",
          )}
        >
          All
        </button>
        {(categories ?? []).map((item) => (
          <button
            key={item.slug}
            type="button"
            onClick={() => {
              setCategory(item.slug);
              updateParam("category", item.slug);
            }}
            className={cn(
              "rounded-full border px-3 py-1 text-[11px] font-medium transition-colors",
              category === item.slug
                ? "border-primary/40 bg-primary/10 text-primary"
                : "border-border/70 text-muted-foreground hover:text-foreground",
            )}
          >
            {item.name}
          </button>
        ))}
        <div className="ml-auto flex flex-wrap items-center gap-1.5">
          <Badge variant="success">{counts.available} available</Badge>
          <Badge variant="danger">{counts.unavailable} unavailable</Badge>
          <Badge variant="warning">{counts.planned} planned</Badge>
          {counts.disabled ? <Badge variant="secondary">{counts.disabled} disabled</Badge> : null}
          <Badge variant="outline">
            {filtered.length} shown
          </Badge>
        </div>
      </div>

      {isError ? (
        <ErrorState
          title="Tool registry unavailable"
          description={error instanceof Error ? error.message : "The catalog could not be loaded."}
          onRetry={() => refetch()}
        />
      ) : isLoading ? (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {Array.from({ length: 9 }).map((_, index) => (
            <Skeleton key={index} className="h-[218px] w-full" />
          ))}
        </div>
      ) : filtered.length === 0 ? (
        <EmptyState
          icon={Boxes}
          title="No tools match these filters"
          description="Clear the search, category or availability filter to see the full registry."
          action={
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                setSearch("");
                setCategory("");
                setStatus("");
                setParams({}, { replace: true });
              }}
            >
              Clear filters
            </Button>
          }
        />
      ) : view === "grid" ? (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {filtered.map((tool) => (
            <ToolCard key={tool.id} tool={tool} />
          ))}
        </div>
      ) : (
        <div className="panel overflow-hidden">
          <Table>
            <THead>
              <TR>
                <TH>Tool</TH>
                <TH>Category</TH>
                <TH>Status</TH>
                <TH>Runtime</TH>
                <TH>Access</TH>
                <TH className="text-right">Action</TH>
              </TR>
            </THead>
            <TBody>
              {filtered.map((tool) => (
                <TR key={tool.id}>
                  <TD>
                    <div className="flex items-center gap-2.5">
                      <span className="grid size-7 place-items-center rounded border border-border/70 bg-surface text-primary">
                        <ToolIcon name={tool.icon} className="size-3.5" />
                      </span>
                      <div>
                        <p className="font-medium">{tool.name}</p>
                        <p className="max-w-[380px] truncate text-[10.5px] text-muted-foreground">{tool.description}</p>
                      </div>
                    </div>
                  </TD>
                  <TD className="text-muted-foreground">{tool.category_name}</TD>
                  <TD><StatusBadge status={tool.status} /></TD>
                  <TD className="text-muted-foreground">{tool.runtime}</TD>
                  <TD>
                    {tool.requires_authorization ? (
                      <Badge variant="warning">Authorized targets</Badge>
                    ) : (
                      <Badge variant="secondary">Standard</Badge>
                    )}
                  </TD>
                  <TD className="text-right">
                    <Button size="sm" variant="outline" asChild>
                      <Link to={tool.launch_route ?? `/tools/${tool.id}`}>Open</Link>
                    </Button>
                  </TD>
                </TR>
              ))}
            </TBody>
          </Table>
        </div>
      )}

      <div className="flex items-center gap-2 rounded-lg border border-border/60 bg-surface/40 px-4 py-3 text-[11px] text-muted-foreground">
        <Star className="size-3.5 text-primary" />
        Favorites are stored per user and appear on your dashboard and workspace.
      </div>
    </div>
  );
}
