import { useState } from "react";
import { Link } from "react-router-dom";
import { FileText, Search, Trash2, Download, FileJson, FileSpreadsheet, FileCode2 } from "lucide-react";
import { toast } from "sonner";
import { PageHeader } from "@/components/layout/page-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ConfirmDialog } from "@/components/ui/dialog";
import { Input, Select } from "@/components/ui/input";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/feedback";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";
import { useDeleteReport, useReports } from "@/lib/queries";
import { useIsAdmin } from "@/store/auth";
import { useDebounced } from "@/hooks/use-debounced";
import { formatBytes, formatDate } from "@/lib/utils";
import type { Report } from "@/types";

const FORMATS = ["", "pdf", "html", "json", "csv"] as const;

const formatStyles: Record<string, { variant: "danger" | "info" | "warning" | "success" | "secondary"; icon: typeof FileText }> = {
  pdf: { variant: "danger", icon: FileText },
  html: { variant: "warning", icon: FileCode2 },
  json: { variant: "info", icon: FileJson },
  csv: { variant: "success", icon: FileSpreadsheet },
};

function FormatBadge({ format }: { format: string }) {
  const style = formatStyles[format] ?? { variant: "secondary" as const, icon: FileText };
  const Icon = style.icon;
  return (
    <Badge variant={style.variant}>
      <Icon className="size-3" /> {format.toUpperCase()}
    </Badge>
  );
}

export default function ReportsPage() {
  const [search, setSearch] = useState("");
  const [format, setFormat] = useState("");
  const [page, setPage] = useState(1);
  const [allUsers, setAllUsers] = useState(false);
  const [pendingDelete, setPendingDelete] = useState<Report | null>(null);
  const debounced = useDebounced(search, 250);
  const isAdmin = useIsAdmin();
  const { data, isLoading, isError, error, refetch } = useReports({
    page,
    search: debounced || undefined,
    format: format || undefined,
    allUsers: isAdmin && allUsers,
  });
  const remove = useDeleteReport();
  const reports = data?.items ?? [];

  function confirmDelete() {
    if (!pendingDelete) return;
    remove.mutate(pendingDelete.id, {
      onSuccess: () => toast.success("Report deleted"),
      onError: (err) => toast.error(err instanceof Error ? err.message : "The report could not be deleted"),
    });
  }

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Evidence archive"
        title="Reports"
        description="Download the assessment reports generated from finished jobs. Every file is rendered from recorded execution output and findings."
        actions={
          <Button variant="outline" asChild>
            <Link to="/history">Scan history</Link>
          </Button>
        }
      />

      <div className="panel flex flex-col gap-3 p-3 sm:flex-row sm:items-center">
        <div className="relative min-w-0 flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={search}
            onChange={(event) => {
              setSearch(event.target.value);
              setPage(1);
            }}
            placeholder="Search reports by title…"
            className="pl-9"
            aria-label="Search reports"
          />
        </div>
        <Select
          value={format}
          onChange={(event) => {
            setFormat(event.target.value);
            setPage(1);
          }}
          aria-label="Filter by format"
          className="sm:w-[150px]"
        >
          {FORMATS.map((item) => (
            <option key={item || "all"} value={item}>
              {item ? item.toUpperCase() : "All formats"}
            </option>
          ))}
        </Select>
        {isAdmin ? (
          <label className="flex shrink-0 items-center gap-2 rounded-md border border-border/70 px-3 py-2 text-xs text-muted-foreground">
            <input
              type="checkbox"
              className="size-3.5 accent-primary"
              checked={allUsers}
              onChange={(event) => {
                setAllUsers(event.target.checked);
                setPage(1);
              }}
            />
            All users
          </label>
        ) : null}
        {data ? <Badge variant="secondary">{data.total} report{data.total === 1 ? "" : "s"}</Badge> : null}
      </div>

      {isError ? (
        <ErrorState
          title="Reports unavailable"
          description={error instanceof Error ? error.message : "The report archive could not be loaded."}
          onRetry={() => refetch()}
        />
      ) : isLoading ? (
        <div className="panel space-y-2 p-4">
          {Array.from({ length: 5 }).map((_, index) => (
            <Skeleton key={index} className="h-12 w-full" />
          ))}
        </div>
      ) : !reports.length ? (
        <EmptyState
          icon={FileText}
          title={search || format ? "No matching reports" : "No reports yet"}
          description={
            search || format
              ? "Adjust the search or format filter to find a generated report."
              : "Finish a job, then generate a PDF, HTML, JSON or CSV report from its detail page."
          }
          action={
            <Button variant="outline" size="sm" asChild>
              <Link to="/jobs">Open running jobs</Link>
            </Button>
          }
        />
      ) : (
        <div className="panel overflow-hidden">
          <Table>
            <THead>
              <TR>
                <TH>Report</TH>
                <TH>Tool</TH>
                <TH>Target</TH>
                <TH>Format</TH>
                <TH>Size</TH>
                <TH>Created</TH>
                <TH className="text-right">Actions</TH>
              </TR>
            </THead>
            <TBody>
              {reports.map((report) => (
                <TR key={report.id}>
                  <TD>
                    <div className="max-w-[320px]">
                      <p className="truncate font-medium text-foreground">{report.title}</p>
                      <p className="truncate font-mono text-[10.5px] text-muted-foreground">
                        job {report.job_id.slice(0, 8)} · report {report.id.slice(0, 8)}
                      </p>
                    </div>
                  </TD>
                  <TD className="text-muted-foreground">{report.tool_name ?? "—"}</TD>
                  <TD className="max-w-[180px] truncate font-mono text-[11px] text-muted-foreground">
                    {report.target ?? "Local execution"}
                  </TD>
                  <TD>
                    <FormatBadge format={report.format} />
                  </TD>
                  <TD className="whitespace-nowrap text-muted-foreground">{formatBytes(report.file_size)}</TD>
                  <TD className="whitespace-nowrap text-muted-foreground">{formatDate(report.created_at)}</TD>
                  <TD>
                    <div className="flex justify-end gap-1.5">
                      <Button variant="outline" size="sm" asChild>
                        <a href={report.download_url} target="_blank" rel="noopener noreferrer" download>
                          <Download className="size-3.5" /> Download
                        </a>
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        aria-label={`Delete report ${report.title}`}
                        onClick={() => setPendingDelete(report)}
                      >
                        <Trash2 className="size-3.5 text-red-300" />
                      </Button>
                    </div>
                  </TD>
                </TR>
              ))}
            </TBody>
          </Table>
        </div>
      )}

      {data && data.pages > 1 ? (
        <div className="flex items-center justify-between text-xs text-muted-foreground">
          <span>
            Page {data.page} of {data.pages}
          </span>
          <div className="flex gap-2">
            <Button variant="outline" size="sm" disabled={page <= 1} onClick={() => setPage((value) => value - 1)}>
              Previous
            </Button>
            <Button variant="outline" size="sm" disabled={page >= data.pages} onClick={() => setPage((value) => value + 1)}>
              Next
            </Button>
          </div>
        </div>
      ) : null}

      <ConfirmDialog
        open={Boolean(pendingDelete)}
        onOpenChange={(open) => {
          if (!open) setPendingDelete(null);
        }}
        title="Delete report?"
        description={
          pendingDelete
            ? `“${pendingDelete.title}” and its stored file will be permanently removed. The source job and its findings are kept.`
            : ""
        }
        confirmLabel="Delete report"
        destructive
        loading={remove.isPending}
        onConfirm={confirmDelete}
      />
    </div>
  );
}
