import { lazy, Suspense, useEffect } from "react";
import { BrowserRouter, Route, Routes } from "react-router-dom";
import { Toaster } from "sonner";
import { AppShell } from "@/components/layout/app-shell";
import { ProtectedRoute } from "@/components/layout/protected-route";
import { ErrorBoundary } from "@/components/error-boundary";
import { Spinner } from "@/components/ui/feedback";
import { useMe } from "@/lib/queries";
import { useAuthStore } from "@/store/auth";

const LoginPage = lazy(() => import("@/features/auth/login-page"));
const RegisterPage = lazy(() => import("@/features/auth/register-page"));
const ForgotPasswordPage = lazy(() =>
  import("@/features/auth/password-pages").then((module) => ({ default: module.ForgotPasswordPage })),
);
const ResetPasswordPage = lazy(() =>
  import("@/features/auth/password-pages").then((module) => ({ default: module.ResetPasswordPage })),
);

const DashboardPage = lazy(() => import("@/features/dashboard/dashboard-page"));
const WorkspacePage = lazy(() => import("@/features/workspace/workspace-page"));
const ToolsPage = lazy(() => import("@/features/tools/tools-page"));
const FavoritesPage = lazy(() => import("@/features/tools/favorites-page"));
const CategoryPage = lazy(() => import("@/features/tools/category-page"));
const ToolWorkspacePage = lazy(() => import("@/features/tools/tool-workspace-page"));
const JobsPage = lazy(() => import("@/features/jobs/jobs-page"));
const JobDetailPage = lazy(() => import("@/features/jobs/job-detail-page"));
const HistoryPage = lazy(() => import("@/features/jobs/history-page"));
const ReportsPage = lazy(() => import("@/features/reports/reports-page"));
const ActivityPage = lazy(() => import("@/features/activity/activity-page"));
const TerminalPage = lazy(() => import("@/features/terminal/terminal-page"));
const CryptographyPage = lazy(() => import("@/features/crypto/cryptography-page"));
const PasswordsPage = lazy(() => import("@/features/crypto/passwords-page"));
const ProfilePage = lazy(() => import("@/features/settings/profile-page"));
const SettingsPage = lazy(() => import("@/features/settings/settings-page"));
const DocumentationPage = lazy(() => import("@/features/docs/documentation-page"));
const HelpPage = lazy(() => import("@/features/docs/help-page"));
const AdminDashboard = lazy(() => import("@/features/admin/admin-dashboard"));
const AdminUsers = lazy(() => import("@/features/admin/admin-users"));
const AdminTools = lazy(() => import("@/features/admin/admin-tools"));
const AdminSystem = lazy(() => import("@/features/admin/admin-system"));
const AdminAudit = lazy(() => import("@/features/admin/admin-audit"));
const NotFoundPage = lazy(() => import("@/features/misc/not-found-page"));

function AuthBootstrap() {
  const { data, isSuccess, isError } = useMe();
  const setSession = useAuthStore((state) => state.setSession);
  const clear = useAuthStore((state) => state.clear);
  const preferences = useAuthStore((state) => state.preferences);

  useEffect(() => {
    if (isSuccess && data) setSession(data.user, data.csrf_token, data.permissions, data.preferences);
  }, [isSuccess, data, setSession]);

  useEffect(() => {
    if (isError) clear();
  }, [isError, clear]);

  useEffect(() => {
    const handler = () => clear();
    window.addEventListener("sudodesk:unauthorized", handler);
    return () => window.removeEventListener("sudodesk:unauthorized", handler);
  }, [clear]);

  useEffect(() => {
    document.documentElement.classList.toggle("reduce-motion", Boolean(preferences.reduce_motion));
  }, [preferences]);

  return null;
}

function RouteFallback() {
  return (
    <div className="grid min-h-[60vh] place-items-center">
      <div className="flex items-center gap-3 text-sm text-muted-foreground">
        <Spinner /> Loading…
      </div>
    </div>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <BrowserRouter>
        <AuthBootstrap />
        <Suspense fallback={<RouteFallback />}>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route path="/register" element={<RegisterPage />} />
            <Route path="/forgot-password" element={<ForgotPasswordPage />} />
            <Route path="/reset-password" element={<ResetPasswordPage />} />

            <Route
              element={
                <ProtectedRoute>
                  <AppShell />
                </ProtectedRoute>
              }
            >
              <Route index element={<DashboardPage />} />
              <Route path="/workspace" element={<WorkspacePage />} />
              <Route path="/tools" element={<ToolsPage />} />
              <Route path="/tools/:toolId" element={<ToolWorkspacePage />} />
              <Route path="/favorites" element={<FavoritesPage />} />
              <Route path="/category/:slug" element={<CategoryPage />} />
              <Route path="/activity" element={<ActivityPage />} />
              <Route path="/terminal" element={<TerminalPage />} />
              <Route path="/jobs" element={<JobsPage />} />
              <Route path="/jobs/:jobId" element={<JobDetailPage />} />
              <Route path="/history" element={<HistoryPage />} />
              <Route path="/reports" element={<ReportsPage />} />
              <Route path="/cryptography" element={<CryptographyPage />} />
              <Route path="/passwords" element={<PasswordsPage />} />
              <Route path="/profile" element={<ProfilePage />} />
              <Route path="/settings" element={<SettingsPage />} />
              <Route path="/documentation" element={<DocumentationPage />} />
              <Route path="/help" element={<HelpPage />} />
              <Route
                path="/admin"
                element={
                  <ProtectedRoute adminOnly>
                    <AdminDashboard />
                  </ProtectedRoute>
                }
              />
              <Route
                path="/admin/users"
                element={
                  <ProtectedRoute adminOnly>
                    <AdminUsers />
                  </ProtectedRoute>
                }
              />
              <Route
                path="/admin/tools"
                element={
                  <ProtectedRoute adminOnly>
                    <AdminTools />
                  </ProtectedRoute>
                }
              />
              <Route
                path="/admin/system"
                element={
                  <ProtectedRoute adminOnly>
                    <AdminSystem />
                  </ProtectedRoute>
                }
              />
              <Route
                path="/admin/audit"
                element={
                  <ProtectedRoute adminOnly>
                    <AdminAudit />
                  </ProtectedRoute>
                }
              />
              <Route path="*" element={<NotFoundPage />} />
            </Route>
          </Routes>
        </Suspense>
        <Toaster
          theme="dark"
          position="top-right"
          toastOptions={{
            style: { background: "#111821", border: "1px solid #22303f", color: "#F1F5F9" },
          }}
        />
      </BrowserRouter>
    </ErrorBoundary>
  );
}
