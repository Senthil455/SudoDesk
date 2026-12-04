export interface User {
  id: string;
  email: string;
  full_name: string;
  role: "admin" | "user";
  is_active: boolean;
  created_at: string;
  last_login_at: string | null;
}

export interface MeResponse {
  user: User;
  csrf_token: string;
  preferences: Record<string, unknown>;
  permissions: string[];
}

export interface AuthResponse {
  user: User;
  csrf_token: string;
  message: string;
}

export interface ParamOption {
  value: string;
  label: string;
  description: string;
}

export interface ToolParameter {
  name: string;
  label: string;
  type:
    | "text"
    | "textarea"
    | "select"
    | "number"
    | "host"
    | "url"
    | "ip"
    | "port"
    | "ports"
    | "file"
    | "hash"
    | "pem";
  required: boolean;
  placeholder: string;
  help: string;
  options: ParamOption[];
  default: string | number | null;
  min: number | null;
  max: number | null;
  max_length: number;
}

export interface ToolProfile {
  id: string;
  name: string;
  description: string;
  risk: string;
}

export type ToolStatus = "available" | "unavailable" | "disabled" | "planned";

export interface Tool {
  id: string;
  name: string;
  description: string;
  category: string;
  category_name: string;
  icon: string;
  version: string;
  runtime: string;
  enabled: boolean;
  available: boolean;
  availability_reason: string;
  status: ToolStatus;
  favorite: boolean;
  requires_authorization: boolean;
  requires_file: boolean;
  requires_network: boolean;
  danger_level: string;
  tags: string[];
  launch_route: string | null;
  supports_jobs: boolean;
  output_format: string;
  docs_markdown: string;
  notes: string;
  network_policy: string;
  parameters: ToolParameter[];
  profiles: ToolProfile[];
}

export interface ToolCategory {
  slug: string;
  name: string;
  description: string;
  icon: string;
  tool_count: number;
  available_count: number;
}

export interface Finding {
  id?: string | null;
  title: string;
  severity: string;
  description: string;
  recommendation: string;
  evidence?: string | null;
}

export interface JobSummary {
  id: string;
  tool_id: string;
  tool_name: string;
  tool_icon: string;
  category: string;
  status: string;
  target: string | null;
  progress: number;
  created_at: string;
  finished_at: string | null;
  duration_ms: number | null;
  user_name: string;
  user_id: string;
  finding_count: number;
}

export interface Job {
  id: string;
  tool_id: string;
  tool: { id: string; name: string; icon: string; category: string } | null;
  user: { id: string; full_name: string; email: string } | null;
  status: string;
  target: string | null;
  params: Record<string, unknown>;
  profile: string | null;
  authorization_confirmed: boolean;
  authorization_reference: string | null;
  progress: number;
  cancel_requested: boolean;
  output_text: string | null;
  output_truncated: boolean;
  error: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  duration_ms: number | null;
  summary: Record<string, unknown> | null;
  findings: Finding[];
}

export interface JobLog {
  sequence: number;
  level: string;
  message: string;
  created_at: string;
}

export interface JobList {
  items: JobSummary[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface Report {
  id: string;
  job_id: string;
  title: string;
  format: string;
  file_name: string;
  file_size: number;
  created_at: string;
  tool_name: string | null;
  tool_id: string | null;
  target: string | null;
  download_url: string;
}

export interface ReportList {
  items: Report[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface HealthService {
  name: string;
  status: string;
  latency_ms: number | null;
  detail: string;
  last_seen: string | null;
}

export interface SystemStatus {
  status: string;
  version: string;
  environment: string;
  uptime_seconds: number;
  database: HealthService;
  redis: HealthService;
  worker: HealthService;
  terminal: HealthService;
  tools: Record<string, number>;
  checked_at: string;
}

export interface DashboardStats {
  available_tools: number;
  total_tools: number;
  running_jobs: number;
  completed_jobs: number;
  failed_jobs: number;
  reports: number;
  unread_notifications: number;
}

export interface ActivityPoint {
  date: string;
  completed: number;
  failed: number;
  total: number;
}

export interface DashboardOverview {
  welcome_name: string;
  stats: DashboardStats;
  recent_jobs: JobSummary[];
  favorite_tools: Tool[];
  categories: ToolCategory[];
  activity_series: ActivityPoint[];
  system: SystemStatus;
  policy: Record<string, unknown>;
}

export interface UploadedFile {
  id: string;
  original_name: string;
  content_type: string;
  size_bytes: number;
  sha256: string;
  created_at: string;
}

export interface TerminalSession {
  id: string;
  name: string;
  status: string;
  mode: string;
  created_at: string;
  last_active_at: string;
  expires_at: string;
  ws_url: string;
}

export interface Session {
  id: string;
  ip_address: string | null;
  user_agent: string | null;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
  current: boolean;
}

export interface AdminStats {
  users_total: number;
  users_active: number;
  admins: number;
  jobs_total: number;
  jobs_running: number;
  jobs_failed: number;
  reports_total: number;
  tools_enabled: number;
  tools_available: number;
  active_terminal_sessions: number;
}

export interface AdminUser extends User {
  job_count: number;
  report_count: number;
}

export interface AdminUserList {
  items: AdminUser[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface AuditLog {
  id: number;
  action: string;
  resource_type: string | null;
  resource_id: string | null;
  status: string;
  ip_address: string | null;
  user_agent: string | null;
  metadata: Record<string, unknown>;
  created_at: string;
  user_email: string | null;
  user_name: string | null;
}

export interface AuditList {
  items: AuditLog[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface AdminSystem {
  environment: string;
  version: string;
  services: { name: string; status: string; detail: string; last_seen: string | null; latency_ms: number | null }[];
  resources: {
    cpu_percent: number;
    memory_percent: number;
    memory_used_mb: number;
    memory_total_mb: number;
    disk_percent: number;
    disk_used_gb: number;
    disk_total_gb: number;
    process_count: number;
    uptime_seconds: number;
    load_average: number[];
  };
  tools: { id?: string; name?: string; status?: string; available?: boolean; enabled?: boolean }[];
  worker_capabilities: string[];
  active_jobs: number;
  active_terminal_sessions: number;
  checked_at: string;
}

export interface SystemConfig {
  key: string;
  value: unknown;
  description: string;
  updated_at: string;
}
