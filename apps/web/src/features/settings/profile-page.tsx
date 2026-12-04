import { useState } from "react";
import { toast } from "sonner";
import { BadgeCheck, CalendarClock, Mail, Shield, UserRound } from "lucide-react";
import { PageHeader } from "@/components/layout/page-header";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { api, ApiError } from "@/lib/api";
import { useAuthStore } from "@/store/auth";
import { formatDate, initials } from "@/lib/utils";
import type { User } from "@/types";

export default function ProfilePage() {
  const user = useAuthStore((state) => state.user);
  const setSession = useAuthStore((state) => state.setSession);
  const permissions = useAuthStore((state) => state.permissions);
  const preferences = useAuthStore((state) => state.preferences);
  const [fullName, setFullName] = useState(user?.full_name ?? "");
  const [saving, setSaving] = useState(false);

  async function save(event: React.FormEvent) {
    event.preventDefault();
    if (!user) return;
    setSaving(true);
    try {
      const updated = await api.patch<User>("/auth/profile", { full_name: fullName.trim() });
      const csrf = (await api.get<{ csrf_token: string }>("/auth/me")).csrf_token;
      setSession(updated, csrf, permissions, preferences);
      toast.success("Profile updated");
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Could not update the profile");
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="space-y-5">
      <PageHeader eyebrow="Account" title="Profile" description="Your identity, role and account metadata." />

      <div className="grid gap-4 lg:grid-cols-[1fr_340px]">
        <Card>
          <CardHeader>
            <CardTitle>Account details</CardTitle>
            <p className="text-xs text-muted-foreground">Email and role are managed by an administrator.</p>
          </CardHeader>
          <CardContent className="space-y-4">
            <form onSubmit={save} className="space-y-3">
              <Field label="Full name" htmlFor="profile-name">
                <Input id="profile-name" value={fullName} onChange={(event) => setFullName(event.target.value)} maxLength={120} />
              </Field>
              <Button type="submit" size="sm" loading={saving} disabled={fullName.trim().length < 2}>
                Save changes
              </Button>
            </form>

            <div className="space-y-2 border-t border-border/60 pt-4 text-[12px]">
              <div className="flex items-center justify-between">
                <span className="inline-flex items-center gap-2 text-muted-foreground"><Mail className="size-3.5" /> Email</span>
                <span>{user?.email}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="inline-flex items-center gap-2 text-muted-foreground"><Shield className="size-3.5" /> Role</span>
                <Badge variant={user?.role === "admin" ? "warning" : "secondary"}>{user?.role}</Badge>
              </div>
              <div className="flex items-center justify-between">
                <span className="inline-flex items-center gap-2 text-muted-foreground"><BadgeCheck className="size-3.5" /> Status</span>
                <Badge variant={user?.is_active ? "success" : "danger"}>{user?.is_active ? "Active" : "Disabled"}</Badge>
              </div>
              <div className="flex items-center justify-between">
                <span className="inline-flex items-center gap-2 text-muted-foreground"><CalendarClock className="size-3.5" /> Member since</span>
                <span>{formatDate(user?.created_at)}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-muted-foreground">Last sign-in</span>
                <span>{formatDate(user?.last_login_at)}</span>
              </div>
            </div>
          </CardContent>
        </Card>

        <div className="space-y-4">
          <Card>
            <CardContent className="flex flex-col items-center gap-3 pt-6 text-center">
              <span className="grid size-16 place-items-center rounded-full border border-primary/25 bg-primary/10 text-xl font-semibold text-primary">
                {initials(user?.full_name)}
              </span>
              <div>
                <p className="text-sm font-medium">{user?.full_name}</p>
                <p className="text-xs text-muted-foreground">{user?.email}</p>
              </div>
              <Badge variant="outline" className="capitalize">
                {user?.role} account
              </Badge>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Effective permissions</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-wrap gap-1.5">
              {permissions.length ? (
                permissions.map((permission) => (
                  <span key={permission} className="rounded border border-border/70 bg-surface/60 px-2 py-0.5 font-mono text-[10px] text-muted-foreground">
                    {permission}
                  </span>
                ))
              ) : (
                <p className="text-xs text-muted-foreground">No permissions reported.</p>
              )}
            </CardContent>
          </Card>

          <div className="flex items-start gap-2 rounded-lg border border-border/60 bg-surface/40 p-3 text-[10.5px] leading-relaxed text-muted-foreground">
            <UserRound className="mt-0.5 size-3.5 shrink-0" />
            To change your email or deactivate this account, contact an administrator. Those changes are audit logged.
          </div>
        </div>
      </div>
    </div>
  );
}
