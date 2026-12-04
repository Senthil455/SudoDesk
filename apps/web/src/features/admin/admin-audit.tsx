import { useState } from "react";
import { FileClock, Search } from "lucide-react";
import { PageHeader } from "@/components/layout/page-header";
import { AdminBadge, AdminSection, AdminTabs } from "@/features/admin/admin-layout";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/feedback";
import { useAdminAudit } from "@/lib/queries";
import { useDebounced } from "@/hooks/use-debounced";
import { formatDate } from "@/lib/utils";

export default function AdminAudit() {
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const debounced = useDebounced(search, 250);
  const { data, isLoading, isError, error, refetch } = useAdminAudit({ page, search: debounced || undefined });

  return (
    <AdminSection>
      <PageHeader
        eyebrow="Administration"
        title="Audit log"
        description="Authentication, job, report, terminal and administrative events. Audit records are append-only."
        actions={<AdminBadge />}
      />
      <AdminTabs />

      <div className="panel flex items-center gap-3 p-3">
        <div className="relative min-w-0 flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input value={search} onChange={(event) => { setSearch(event.target.value); setPage(1); }} placeholder="Search action, user or resource…" className="pl-9" aria-label="Search audit log" />
        </div>
        {data ? <Badge variant="outline">{data.total} events</Badge> : null}
      </div>

      {isError ? (
        <ErrorState title="Audit log unavailable" description={error instanceof Error ? error.message : "Could not load audit events."} onRetry={() => refetch()} />
      ) : isLoading ? (
        <div className="panel space-y-2 p-4">
          {Array.from({ length: 8 }).map((_, index) => <Skeleton key={index} className="h-11 w-full" />)}
        </div>
      ) : !data?.items.length ? (
        <EmptyState icon={FileClock} title="No audit events" description="Privileged actions and authentication events will appear here." />
      ) : (
        <div className="panel overflow-hidden">
          <Table>
            <THead>
              <TR>
                <TH>Time</TH>
                <TH>Action</TH>
                <TH>User</TH>
                <TH>Resource</TH>
                <TH>Status</TH>
                <TH>Source</TH>
              </TR>
            </THead>
            <TBody>
              {data.items.map((event) => (
                <TR key={event.id}>
                  <TD className="whitespace-nowrap text-[11px] text-muted-foreground">{formatDate(event.created_at)}</TD>
                  <TD className="font-mono text-[11px]">{event.action}</TD>
                  <TD className="text-[11px]">
                    {event.user_name ?? "system"}
                    {event.user_email ? <span className="block text-[10px] text-muted-foreground">{event.user_email}</span> : null}
                  </TD>
                  <TD className="font-mono text-[10.5px] text-muted-foreground">
                    {event.resource_type ? `${event.resource_type}:${event.resource_id?.slice(0, 8) ?? ""}` : "—"}
                  </TD>
                  <TD>
                    <Badge variant={event.status === "success" ? "success" : event.status === "failure" ? "danger" : "secondary"}>{event.status}</Badge>
                  </TD>
                  <TD className="font-mono text-[10.5px] text-muted-foreground">{event.ip_address ?? "—"}</TD>
                </TR>
              ))}
            </TBody>
          </Table>
        </div>
      )}

      {data && data.pages > 1 ? (
        <div className="flex items-center justify-between text-xs text-muted-foreground">
          <span>Page {data.page} of {data.pages}</span>
          <div className="flex gap-2">
            <Button variant="outline" size="sm" disabled={page <= 1} onClick={() => setPage((value) => value - 1)}>Previous</Button>
            <Button variant="outline" size="sm" disabled={page >= data.pages} onClick={() => setPage((value) => value + 1)}>Next</Button>
          </div>
        </div>
      ) : null}
    </AdminSection>
  );
}
