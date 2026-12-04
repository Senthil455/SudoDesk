import { useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { ArrowRight, LockKeyhole, Mail } from "lucide-react";
import { AuthLayout } from "@/features/auth/auth-layout";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/input";
import { api, ApiError } from "@/lib/api";
import { useAuthStore } from "@/store/auth";
import type { AuthResponse } from "@/types";

export default function LoginPage() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [remember, setRemember] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const setSession = useAuthStore((state) => state.setSession);
  const navigate = useNavigate();
  const location = useLocation();
  const from = (location.state as { from?: string } | null)?.from ?? "/";

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const response = await api.post<AuthResponse>("/auth/login", { email, password, remember });
      setSession(response.user, response.csrf_token);
      toast.success(`Welcome back, ${response.user.full_name.split(" ")[0]}`);
      navigate(from, { replace: true });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Unable to sign in");
    } finally {
      setLoading(false);
    }
  }

  return (
    <AuthLayout>
      <div className="w-full max-w-[400px] space-y-6">
        <div className="space-y-1.5">
          <p className="eyebrow text-primary/80">Secure sign in</p>
          <h1 className="text-2xl font-semibold tracking-tight">Access your workspace</h1>
          <p className="text-sm text-muted-foreground">Use the account provisioned for your security team.</p>
        </div>

        <form onSubmit={submit} className="space-y-4" noValidate>
          <Field label="Email address" htmlFor="email" required>
            <div className="relative">
              <Mail className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground/60" />
              <Input
                id="email"
                type="email"
                autoComplete="email"
                required
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                placeholder="operator@your-team.com"
                className="pl-9"
              />
            </div>
          </Field>

          <Field label="Password" htmlFor="password" required>
            <div className="relative">
              <LockKeyhole className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground/60" />
              <Input
                id="password"
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                placeholder="••••••••••••"
                className="pl-9"
              />
            </div>
          </Field>

          <div className="flex items-center justify-between text-xs">
            <label className="inline-flex cursor-pointer items-center gap-2 text-muted-foreground">
              <input
                type="checkbox"
                checked={remember}
                onChange={(event) => setRemember(event.target.checked)}
                className="size-3.5 rounded border-border bg-background accent-[#00E599]"
              />
              Keep me signed in
            </label>
            <Link to="/forgot-password" className="text-primary/90 hover:text-primary">
              Forgot password?
            </Link>
          </div>

          {error ? (
            <p role="alert" className="rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">
              {error}
            </p>
          ) : null}

          <Button type="submit" className="w-full" size="lg" loading={loading}>
            Sign in <ArrowRight className="size-4" />
          </Button>
        </form>

        <p className="text-center text-xs text-muted-foreground">
          No account yet?{" "}
          <Link to="/register" className="font-medium text-primary hover:underline">
            Request access
          </Link>
        </p>
      </div>
    </AuthLayout>
  );
}
