import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "@/lib/api";
import type {
  AdminStats,
  AdminSystem,
  AdminUserList,
  AuditList,
  DashboardOverview,
  Job,
  JobList,
  JobLog,
  MeResponse,
  ReportList,
  Session,
  SystemConfig,
  SystemStatus,
  TerminalSession,
  Tool,
  ToolCategory,
  ToolStatus,
  UploadedFile,
} from "@/types";

export const queryKeys = {
  me: ["me"] as const,
  tools: (params?: Record<string, unknown>) => ["tools", params ?? {}] as const,
  tool: (id: string) => ["tool", id] as const,
  categories: ["categories"] as const,
  favorites: ["favorites"] as const,
  dashboard: ["dashboard"] as const,
  system: ["system-status"] as const,
  jobs: (params?: Record<string, unknown>) => ["jobs", params ?? {}] as const,
  job: (id: string) => ["job", id] as const,
  jobLogs: (id: string) => ["job-logs", id] as const,
  reports: (params?: Record<string, unknown>) => ["reports", params ?? {}] as const,
  files: ["files"] as const,
  sessions: ["sessions"] as const,
  terminals: ["terminals"] as const,
  adminStats: ["admin", "stats"] as const,
  adminUsers: (params?: Record<string, unknown>) => ["admin", "users", params ?? {}] as const,
  adminSystem: ["admin", "system"] as const,
  adminAudit: (params?: Record<string, unknown>) => ["admin", "audit", params ?? {}] as const,
  adminConfig: ["admin", "config"] as const,
  adminTools: ["admin", "tools"] as const,
};

export function useMe() {
  return useQuery({ queryKey: queryKeys.me, queryFn: () => api.get<MeResponse>("/auth/me"), retry: false });
}

export function useDashboard() {
  return useQuery({
    queryKey: queryKeys.dashboard,
    queryFn: () => api.get<DashboardOverview>("/dashboard/overview"),
  });
}

export function useSystemStatus() {
  return useQuery({
    queryKey: queryKeys.system,
    queryFn: () => api.get<SystemStatus>("/dashboard/system-status"),
    refetchInterval: 30_000,
  });
}

export function useTools(
  params: { category?: string; search?: string; status?: ToolStatus; available?: boolean } = {},
) {
  const query = new URLSearchParams();
  if (params.category) query.set("category", params.category);
  if (params.search) query.set("search", params.search);
  if (params.status) query.set("status", params.status);
  if (params.available) query.set("available", "true");
  const suffix = query.toString();
  return useQuery({
    queryKey: queryKeys.tools(params as Record<string, unknown>),
    queryFn: () => api.get<Tool[]>(`/tools${suffix ? `?${suffix}` : ""}`),
  });
}

export function useTool(toolId: string) {
  return useQuery({
    queryKey: queryKeys.tool(toolId),
    queryFn: () => api.get<Tool>(`/tools/${toolId}`),
    enabled: Boolean(toolId),
  });
}

export function useCategories() {
  return useQuery({ queryKey: queryKeys.categories, queryFn: () => api.get<ToolCategory[]>("/tools/categories") });
}

export function useFavorites() {
  return useQuery({ queryKey: queryKeys.favorites, queryFn: () => api.get<Tool[]>("/favorites") });
}

export function useToggleFavorite() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ toolId, favorite }: { toolId: string; favorite: boolean }) =>
      favorite ? api.delete(`/favorites/${toolId}`) : api.post("/favorites", { tool_id: toolId }),
    onSuccess: () => {
      client.invalidateQueries({ queryKey: ["tools"] });
      client.invalidateQueries({ queryKey: queryKeys.favorites });
      client.invalidateQueries({ queryKey: queryKeys.dashboard });
      client.invalidateQueries({ queryKey: ["tool"] });
    },
  });
}

export function useJobs(params: { page?: number; status?: string; search?: string; toolId?: string } = {}) {
  const query = new URLSearchParams();
  if (params.page) query.set("page", String(params.page));
  if (params.status) query.set("status", params.status);
  if (params.search) query.set("search", params.search);
  if (params.toolId) query.set("tool_id", params.toolId);
  const suffix = query.toString();
  return useQuery({
    queryKey: queryKeys.jobs(params as Record<string, unknown>),
    queryFn: () => api.get<JobList>(`/jobs${suffix ? `?${suffix}` : ""}`),
    refetchInterval: 10_000,
  });
}

export function useJob(jobId?: string, live = true) {
  return useQuery({
    queryKey: queryKeys.job(jobId ?? ""),
    queryFn: () => api.get<Job>(`/jobs/${jobId}`),
    enabled: Boolean(jobId),
    refetchInterval: (query) => {
      if (!live) return false;
      const status = query.state.data?.status;
      return status && ["queued", "initializing", "running"].includes(status) ? 1_500 : false;
    },
  });
}

export function useJobLogs(jobId?: string, live = true) {
  return useQuery({
    queryKey: queryKeys.jobLogs(jobId ?? ""),
    queryFn: () => api.get<{ items: JobLog[]; total: number }>(`/jobs/${jobId}/logs`),
    enabled: Boolean(jobId),
    refetchInterval: live ? 2_500 : false,
  });
}

export function useCancelJob() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (jobId: string) => api.post(`/jobs/${jobId}/cancel`),
    onSuccess: () => {
      client.invalidateQueries({ queryKey: ["jobs"] });
      client.invalidateQueries({ queryKey: ["job"] });
    },
  });
}

export function useReports(
  params: { page?: number; search?: string; format?: string; allUsers?: boolean } = {},
) {
  const query = new URLSearchParams();
  if (params.page) query.set("page", String(params.page));
  if (params.search) query.set("search", params.search);
  if (params.format) query.set("format", params.format);
  if (params.allUsers) query.set("all_users", "true");
  const suffix = query.toString();
  return useQuery({
    queryKey: queryKeys.reports(params as Record<string, unknown>),
    queryFn: () => api.get<ReportList>(`/reports${suffix ? `?${suffix}` : ""}`),
  });
}

export function useDeleteReport() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (reportId: string) => api.delete(`/reports/${reportId}`),
    onSuccess: () => {
      client.invalidateQueries({ queryKey: ["reports"] });
      client.invalidateQueries({ queryKey: queryKeys.dashboard });
    },
  });
}

export function useFiles() {
  return useQuery({ queryKey: queryKeys.files, queryFn: () => api.get<UploadedFile[]>("/files") });
}

export function useSessions() {
  return useQuery({ queryKey: queryKeys.sessions, queryFn: () => api.get<Session[]>("/auth/sessions") });
}

export function useTerminalSessions() {
  return useQuery({ queryKey: queryKeys.terminals, queryFn: () => api.get<{ items: TerminalSession[] }>("/terminal/sessions") });
}

export function useAdminStats() {
  return useQuery({ queryKey: queryKeys.adminStats, queryFn: () => api.get<AdminStats>("/admin/stats") });
}

export function useAdminUsers(params: { page?: number; search?: string; role?: string } = {}) {
  const query = new URLSearchParams();
  if (params.page) query.set("page", String(params.page));
  if (params.search) query.set("search", params.search);
  if (params.role) query.set("role", params.role);
  const suffix = query.toString();
  return useQuery({
    queryKey: queryKeys.adminUsers(params as Record<string, unknown>),
    queryFn: () => api.get<AdminUserList>(`/admin/users${suffix ? `?${suffix}` : ""}`),
  });
}

export function useAdminSystem() {
  return useQuery({
    queryKey: queryKeys.adminSystem,
    queryFn: () => api.get<AdminSystem>("/admin/system"),
    refetchInterval: 30_000,
  });
}

export function useAdminAudit(params: { page?: number; search?: string } = {}) {
  const query = new URLSearchParams();
  if (params.page) query.set("page", String(params.page));
  if (params.search) query.set("search", params.search);
  const suffix = query.toString();
  return useQuery({
    queryKey: queryKeys.adminAudit(params as Record<string, unknown>),
    queryFn: () => api.get<AuditList>(`/admin/audit${suffix ? `?${suffix}` : ""}`),
  });
}

export function useAdminConfig() {
  return useQuery({ queryKey: queryKeys.adminConfig, queryFn: () => api.get<SystemConfig[]>("/admin/config") });
}

export function useAdminTools() {
  return useQuery({ queryKey: queryKeys.adminTools, queryFn: () => api.get<Tool[]>("/admin/tools") });
}
