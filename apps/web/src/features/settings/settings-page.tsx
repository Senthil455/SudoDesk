import { useEffect, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { KeyRound, Laptop, Monitor, Save, ShieldCheck, Trash2, ZapOff } from "lucide-react";
import { PageHeader } from "@/components/layout/page-header";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, Input, Select } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ConfirmDialog } from "@/components/ui/dialog";
import { useAuthStore } from "@/store/auth";
import { api, ApiError } from "@/lib/api";
import { queryKeys, useSessions } from "@/lib/queries";
import { formatDate } from "@/lib/utils";

interface Preferences {
  reduce_motion?: boolean;
  terminal_font_size?: number;
}

export default function SettingsPage() {
  const user = useAuthStore((state) => state.user);
  const preferences = useAuthStore((state) => state.preferences);
  const setPreferences = useAuthStore((state) => state.setPreferences);
  const client = useQueryClient();
  const sessions = useSessions();

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [passwordLoading, setPasswordLoading] = useState(false);
  const [passwordError, setPasswordError] = useState<string | null>(null);

  const [prefs, setPrefs] = useState<Preferences>({
    reduce_motion: Boolean((preferences as Preferences).reduce_motion),
    terminal_font_size: Number((preferences as Preferences).terminal_font_size) || 13,
  });
  const [savingPrefs, setSavingPrefs] = useState(false);
  const [revokeTarget, setRevokeTarget] = useState<string | null>(null);

  useEffect(() => {
    setPrefs({
      reduce_motion: Boolean((preferences as Preferences).reduce_motion),
      terminal_font_size: Number((preferences as Preferences).terminal_font_size) || 13,
    });
  }, [preferences]);

  async function changePassword(event: React.FormEvent) {
    event.preventDefault();
    setPasswordError(null);
    if (newPassword !== confirmPassword) {
      setPasswordError("New passwords do not match");
      return;
    }
    setPasswordLoading(true);
    try {
      await api.post("/auth/change-password", { current_password: currentPassword, new_password: newPassword });
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      toast.success("Password updated. Other sessions were signed out.");
      client.invalidateQueries({ queryKey: queryKeys.sessions });
    } catch (error) {
      setPasswordError(error instanceof ApiError ? error.message : "Could not change the password");
    } finally {
      setPasswordLoading(false);
    }
  }

  async function savePreferences() {
    setSavingPrefs(true);
    try {
      const response = await api.put<{ preferences: Record<string, unknown> }>("/auth/preferences", { preferences: prefs });
      setPreferences(response.preferences);
      document.documentElement.classList.toggle("reduce-motion", Boolean(prefs.reduce_motion));
      toast.success("Preferences saved");
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Could not save preferences");
    } finally {
      setSavingPrefs(false);
    }
  }

  async function revoke(sessionId: string) {
    try {
      await api.delete(`/auth/sessions/${sessionId}`);
      client.invalidateQueries({ queryKey: queryKeys.sessions });
      toast.success("Session revoked");
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Could not revoke the session");
    }
  }

  return (
    <div className="space-y-5">
      <PageHeader eyebrow="Configuration" title="Settings" description="Security, session and workspace preferences for your account." />

      <Tabs defaultValue="security">
        <TabsList>
          <TabsTrigger value="security">Security</TabsTrigger>
          <TabsTrigger value="sessions">Sessions</TabsTrigger>
          <TabsTrigger value="preferences">Preferences</TabsTrigger>
          <TabsTrigger value="about">About</TabsTrigger>
        </TabsList>

        <TabsContent value="security">
          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle className="inline-flex items-center gap-2"><KeyRound className="size-4 text-primary" /> Change password</CardTitle>
                <p className="text-xs text-muted-foreground">Changing your password signs out all other sessions.</p>
              </CardHeader>
              <CardContent>
                <form onSubmit={changePassword} className="space-y-3">
                  <Field label="Current password" htmlFor="current-password" required>
                    <Input id="current-password" type="password" autoComplete="current-password" value={currentPassword} onChange={(event) => setCurrentPassword(event.target.value)} />
                  </Field>
                  <Field label="New password" htmlFor="new-password" required hint="Minimum 10 characters with upper, lower, digit and symbol.">
                    <Input id="new-password" type="password" autoComplete="new-password" value={newPassword} onChange={(event) => setNewPassword(event.target.value)} />
                  </Field>
                  <Field label="Confirm new password" htmlFor="confirm-password" required>
                    <Input id="confirm-password" type="password" autoComplete="new-password" value={confirmPassword} onChange={(event) => setConfirmPassword(event.target.value)} />
                  </Field>
                  {passwordError ? <p role="alert" className="text-xs text-red-300">{passwordError}</p> : null}
                  <Button type="submit" size="sm" loading={passwordLoading}>
                    Update password
                  </Button>
                </form>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="inline-flex items-center gap-2"><ShieldCheck className="size-4 text-primary" /> Account posture</CardTitle>
              </CardHeader>
              <CardContent className="space-y-2 text-[11.5px] text-muted-foreground">
                <p className="flex justify-between gap-3"><span>Role</span><Badge variant={user?.role === "admin" ? "warning" : "secondary"}>{user?.role}</Badge></p>
                <p className="flex justify-between gap-3"><span>Account status</span><Badge variant={user?.is_active ? "success" : "danger"}>{user?.is_active ? "Active" : "Disabled"}</Badge></p>
                <p className="flex justify-between gap-3"><span>Password hashing</span><span className="font-mono text-foreground">Argon2id</span></p>
                <p className="flex justify-between gap-3"><span>Session cookies</span><span className="font-mono text-foreground">HttpOnly · SameSite=Lax</span></p>
                <p className="flex justify-between gap-3"><span>CSRF protection</span><span className="font-mono text-foreground">Enabled</span></p>
                <p className="mt-3 rounded border border-border/60 bg-surface/40 p-2.5 leading-relaxed">
                  Failed sign-ins are rate limited and temporarily lock the account. All authentication events are audit logged.
                </p>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        <TabsContent value="sessions">
          <Card>
            <CardHeader>
              <CardTitle>Active sessions</CardTitle>
              <p className="text-xs text-muted-foreground">Only revoke sessions you do not recognise.</p>
            </CardHeader>
            <CardContent className="space-y-2">
              {sessions.isLoading ? (
                <p className="text-xs text-muted-foreground">Loading sessions…</p>
              ) : sessions.data?.length ? (
                sessions.data.map((session) => (
                  <div key={session.id} className="flex flex-wrap items-center gap-3 rounded-md border border-border/60 bg-surface/40 px-3 py-2.5">
                    <Laptop className="size-4 text-muted-foreground" />
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-[12px]">{session.user_agent || "Unknown client"}</p>
                      <p className="text-[10px] text-muted-foreground">
                        IP {session.ip_address || "—"} · last seen {formatDate(session.last_seen_at)} · expires {formatDate(session.expires_at)}
                      </p>
                    </div>
                    {session.current ? (
                      <Badge variant="success">This session</Badge>
                    ) : (
                      <Button variant="outline" size="sm" onClick={() => setRevokeTarget(session.id)}>
                        <Trash2 className="size-3.5" /> Revoke
                      </Button>
                    )}
                  </div>
                ))
              ) : (
                <p className="text-xs text-muted-foreground">No active sessions reported.</p>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="preferences">
          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle>Workspace preferences</CardTitle>
                <p className="text-xs text-muted-foreground">Stored against your account on the backend.</p>
              </CardHeader>
              <CardContent className="space-y-4">
                <label className="flex items-start justify-between gap-4 rounded-md border border-border/60 bg-surface/40 p-3">
                  <span className="space-y-0.5">
                    <span className="flex items-center gap-1.5 text-[12px] font-medium"><ZapOff className="size-3.5 text-primary" /> Reduce motion</span>
                    <span className="block text-[10.5px] text-muted-foreground">Disable non-essential interface animations.</span>
                  </span>
                  <input
                    type="checkbox"
                    checked={Boolean(prefs.reduce_motion)}
                    onChange={(event) => setPrefs((previous) => ({ ...previous, reduce_motion: event.target.checked }))}
                    className="mt-0.5 size-4 rounded border-border bg-background accent-[#00E599]"
                  />
                </label>

                <Field label="Terminal font size" htmlFor="terminal-font" hint="Applies to newly opened terminal panes.">
                  <Select
                    id="terminal-font"
                    value={String(prefs.terminal_font_size)}
                    onChange={(event) => setPrefs((previous) => ({ ...previous, terminal_font_size: Number(event.target.value) }))}
                  >
                    {[12, 13, 14, 15, 16].map((size) => (
                      <option key={size} value={size}>
                        {size}px
                      </option>
                    ))}
                  </Select>
                </Field>

                <Button onClick={() => void savePreferences()} loading={savingPrefs}>
                  <Save className="size-4" /> Save preferences
                </Button>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Appearance</CardTitle>
              </CardHeader>
              <CardContent className="space-y-3 text-[11.5px] leading-relaxed text-muted-foreground">
                <div className="flex items-center gap-3 rounded-md border border-border/60 bg-surface/40 p-3">
                  <Monitor className="size-4 text-primary" />
                  <div>
                    <p className="font-medium text-foreground">Dark operations theme</p>
                    <p>Optimised for long working sessions in a security operations environment.</p>
                  </div>
                  <Badge variant="success" className="ml-auto">Active</Badge>
                </div>
                <p>
                  A light theme is not included in this release. The design tokens are centralised in
                  <code className="mx-1 rounded bg-white/5 px-1 py-0.5 font-mono text-[10px]">index.css</code>
                  so an alternate theme can be added without touching components.
                </p>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        <TabsContent value="about">
          <Card>
            <CardHeader>
              <CardTitle>About SudoDesk</CardTitle>
            </CardHeader>
            <CardContent className="grid gap-3 text-[11.5px] leading-relaxed text-muted-foreground sm:grid-cols-2">
              <p><span className="text-foreground">Product:</span> SudoDesk · One Desk. Every Security Tool.</p>
              <p><span className="text-foreground">Purpose:</span> Authorized security testing, defensive analysis and lab education.</p>
              <p><span className="text-foreground">Execution:</span> Tools run server-side with validated arguments under a lab target policy.</p>
              <p><span className="text-foreground">Data:</span> Jobs, reports and audit logs persist in the platform database.</p>
              <p><span className="text-foreground">Browser storage:</span> Only UI preferences and saved tool form values are stored locally.</p>
              <p><span className="text-foreground">Version:</span> 1.0.0</p>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      <ConfirmDialog
        open={Boolean(revokeTarget)}
        onOpenChange={(open) => (!open ? setRevokeTarget(null) : null)}
        title="Revoke this session?"
        description="The browser using this session will be signed out immediately."
        confirmLabel="Revoke session"
        destructive
        onConfirm={() => revokeTarget && void revoke(revokeTarget)}
      />
    </div>
  );
}
