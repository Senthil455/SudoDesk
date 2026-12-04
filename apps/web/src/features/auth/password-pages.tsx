import { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { ArrowLeft, ArrowRight } from "lucide-react";
import { AuthLayout } from "@/features/auth/auth-layout";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/input";
import { api, ApiError } from "@/lib/api";

function Shell({ title, subtitle, children }: { title: string; subtitle: string; children: React.ReactNode }) {
  return (
    <AuthLayout>
      <div className="w-full max-w-[400px] space-y-6">
        <div className="space-y-1.5">
          <p className="eyebrow text-primary/80">Account recovery</p>
          <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
          <p className="text-sm leading-relaxed text-muted-foreground">{subtitle}</p>
        </div>
        {children}
        <Link to="/login" className="inline-flex items-center gap-1.5 text-xs text-muted-foreground hover:text-foreground">
          <ArrowLeft className="size-3.5" /> Back to sign in
        </Link>
      </div>
    </AuthLayout>
  );
}

export function ForgotPasswordPage() {
  const [email, setEmail] = useState("");
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [devToken, setDevToken] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const response = await api.post<{ message: string; reset_token: string | null }>("/auth/forgot-password", { email });
      setMessage(response.message);
      setDevToken(response.reset_token);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Unable to request a reset link");
    } finally {
      setLoading(false);
    }
  }

  return (
    <Shell
      title="Reset your password"
      subtitle="Enter the email address tied to your SudoDesk account. If it exists, a single-use reset link will be issued."
    >
      {message ? (
        <div className="space-y-3 rounded-lg border border-border/70 bg-surface/70 p-4 text-xs leading-relaxed text-muted-foreground">
          <p>{message}</p>
          {devToken ? (
            <div className="space-y-1.5">
              <p className="text-[10.5px] font-semibold uppercase tracking-wider text-amber-300">Development reset token</p>
              <Link
                to={`/reset-password?token=${encodeURIComponent(devToken)}`}
                className="break-all font-mono text-[11px] text-primary hover:underline"
              >
                Continue to reset form
              </Link>
            </div>
          ) : null}
        </div>
      ) : (
        <form onSubmit={submit} className="space-y-4" noValidate>
          <Field label="Email address" htmlFor="email" required>
            <Input id="email" type="email" autoComplete="email" value={email} onChange={(event) => setEmail(event.target.value)} placeholder="operator@your-team.com" />
          </Field>
          {error ? <p role="alert" className="text-xs text-red-300">{error}</p> : null}
          <Button type="submit" className="w-full" loading={loading}>
            Send reset link <ArrowRight className="size-4" />
          </Button>
        </form>
      )}
    </Shell>
  );
}

export function ResetPasswordPage() {
  const [params] = useSearchParams();
  const token = params.get("token") ?? "";
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const navigate = useNavigate();

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setError(null);
    if (password !== confirm) {
      setError("Passwords do not match");
      return;
    }
    setLoading(true);
    try {
      await api.post("/auth/reset-password", { token, new_password: password });
      toast.success("Password updated. Sign in with your new password.");
      navigate("/login", { replace: true });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Unable to reset the password");
    } finally {
      setLoading(false);
    }
  }

  return (
    <Shell title="Choose a new password" subtitle="Use a unique passphrase of at least 10 characters. All other sessions are signed out after a reset.">
      {!token ? (
        <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
          This page requires a valid reset token. Request a new link from the forgot password page.
        </p>
      ) : (
        <form onSubmit={submit} className="space-y-4" noValidate>
          <Field label="New password" htmlFor="new_password" required>
            <Input id="new_password" type="password" autoComplete="new-password" value={password} onChange={(event) => setPassword(event.target.value)} />
          </Field>
          <Field label="Confirm new password" htmlFor="confirm_password" required>
            <Input id="confirm_password" type="password" autoComplete="new-password" value={confirm} onChange={(event) => setConfirm(event.target.value)} />
          </Field>
          {error ? <p role="alert" className="text-xs text-red-300">{error}</p> : null}
          <Button type="submit" className="w-full" loading={loading}>
            Update password <ArrowRight className="size-4" />
          </Button>
        </form>
      )}
    </Shell>
  );
}
