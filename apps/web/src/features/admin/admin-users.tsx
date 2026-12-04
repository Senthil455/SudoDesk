import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Search, ShieldCheck, UserCheck, UserX } from "lucide-react";
import { PageHeader } from "@/components/layout/page-header";
import { AdminBadge, AdminSection, AdminTabs } from "@/features/admin/admin-layout";
import { Button } from "@/components/ui/button";
import { Input, Select } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";
import { ErrorState, Skeleton } from "@/components/ui/feedback";
import { api, ApiError } from "@/lib/api";
import { useAdminUsers } from "@/lib/queries";
import { useDebounced } from "@/hooks/use-debounced";
import { formatDate } from "@/lib/utils";
import type { AdminUser } from "@/types";

export default function AdminUsers() {
  const [search, setSearch] = useState("");
  const [role, setRole] = useState("");
  const [page, setPage] = useState(1);
  const debounced = useDebounced(search, 250);
  const { data, isLoading, isError, error, refetch } = useAdminUsers({ page, search: debounced || undefined, role: role || undefined });
  const client = useQueryClient();
  const [pending, setPending] = useState<string | null>(null);

  async function updateUser(user: AdminUser, patch: Record<string, unknown>, message: string) {
    setPending(user.id);
    try {
      await api.patch(`/admin/users/${user.id}`, patch);
      await client.invalidateQueries({ queryKey: ["admin"] });
      toast.success(message);
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : "The update failed");
    } finally {
      setPending(null);
    }
  }

  return (
    <AdminSection>
      <PageHeader
        eyebrow="Administration"
        title="User management"
        description="Manage roles and account activation. Users cannot elevate their own privileges."
        actions={<AdminBadge />}
      />
      <AdminTabs />

      <div className="panel flex flex-col gap-3 p-3 sm:flex-row sm:items-center">
        <div className="relative min-w-0 flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={search}
            onChange={(event) => {
              setSearch(event.target.value);
              setPage(1);
            }}
            placeholder="Search name or email…"
            className="pl-9"
            aria-label="Search users"
          />
        </div>
        <Select value={role} onChange={(event) => { setRole(event.target.value); setPage(1); }} aria-label="Filter by role" className="sm:w-[150px]">
          <option value="">All roles</option>
          <option value="admin">Administrators</option>
          <option value="user">Standard users</option>
        </Select>
        {data ? <Badge variant="outline">{data.total} accounts</Badge> : null}
      </div>

      {isError ? (
        <ErrorState title="Users unavailable" description={error instanceof Error ? error.message : "Could not load users."} onRetry={() => refetch()} />
      ) : isLoading ? (
        <div className="panel space-y-2 p-4">
          {Array.from({ length: 6 }).map((_, index) => <Skeleton key={index} className="h-12 w-full" />)}
        </div>
      ) : (
        <div className="panel overflow-hidden">
          <Table>
            <THead>
              <TR>
                <TH>User</TH>
                <TH>Role</TH>
                <TH>Status</TH>
                <TH>Activity</TH>
                <TH>Joined</TH>
                <TH className="text-right">Actions</TH>
              </TR>
            </THead>
            <TBody>
              {(data?.items ?? []).map((user) => (
                <TR key={user.id}>
                  <TD>
                    <p className="font-medium">{user.full_name}</p>
                    <p className="text-[10.5px] text-muted-foreground">{user.email}</p>
                  </TD>
                  <TD>
                    <Select
                      value={user.role}
                      disabled={pending === user.id}
                      onChange={(event) => void updateUser(user, { role: event.target.value }, "Role updated")}
                      className="h-7 w-[110px] text-[11px]"
                      aria-label={`Role for ${user.full_name}`}
                    >
                      <option value="user">user</option>
                      <option value="admin">admin</option>
                    </Select>
                  </TD>
                  <TD>
                    <Badge variant={user.is_active ? "success" : "danger"}>{user.is_active ? "active" : "disabled"}</Badge>
                  </TD>
                  <TD className="text-[11px] text-muted-foreground">
                    {user.job_count} jobs · {user.report_count} reports
                  </TD>
                  <TD className="whitespace-nowrap text-[11px] text-muted-foreground">{formatDate(user.created_at, false)}</TD>
                  <TD className="text-right">
                    <Button
                      variant="outline"
                      size="sm"
                      loading={pending === user.id}
                      onClick={() =>
                        void updateUser(
                          user,
                          { is_active: !user.is_active },
                          user.is_active ? "Account disabled" : "Account enabled",
                        )
                      }
                    >
                      {user.is_active ? <UserX className="size-3.5" /> : <UserCheck className="size-3.5" />}
                      {user.is_active ? "Disable" : "Enable"}
                    </Button>
                  </TD>
                </TR>
              ))}
              {data?.items.length === 0 ? (
                <TR>
                  <TD colSpan={6} className="py-10 text-center text-xs text-muted-foreground">No users match this filter.</TD>
                </TR>
              ) : null}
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

      <div className="flex items-start gap-2 rounded-lg border border-border/60 bg-surface/40 p-3 text-[10.5px] leading-relaxed text-muted-foreground">
        <ShieldCheck className="mt-0.5 size-3.5 shrink-0 text-primary" />
        Disabling an account blocks sign-in immediately. Role changes take effect on the user's next request and are audit
        logged. The last active administrator cannot be demoted or disabled by this interface.
      </div>
    </AdminSection>
  );
}
