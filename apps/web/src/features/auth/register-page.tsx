import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { ArrowRight, Check, X } from "lucide-react";
import { AuthLayout } from "@/features/auth/auth-layout";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/input";
import { api, ApiError } from "@/lib/api";
import type { User } from "@/types";

const checks = [
  { key: "length", label: "10 or more characters", test: (value: string) => value.length >= 10 },
  { key: "upper", label: "Uppercase letter", test: (value: string) => /[A-Z]/.test(value) },
  { key: "lower", label: "Lowercase letter", test: (value: string) => /[a-z]/.test(value) },
  { key: "digit", label: "Number", test: (value: string) => /\d/.test(value) },
  { key: "symbol", label: "Symbol", test: (value: string) => /[^A-Za-z0-9]/.test(value) },
];

export default function RegisterPage() {
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const navigate = useNavigate();

  const passed = useMemo(() => checks.filter((check) => check.test(password)), [password]);
  const valid = passed.length === checks.length && password === confirm && fullName.trim().length >= 2;

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setError(null);
    if (!valid) {
      setError("Complete every password requirement and confirm the password.");
      return;
    }
    setLoading(true);
    try {
      await api.post<{ message: string; user: User }>("/auth/register", {
        full_name: fullName.trim(),
        email,
        password,
      });
      toast.success("Account created. Sign in to continue.");
      navigate("/login", { replace: true });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Registration failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <AuthLayout>
      <div className="w-full max-w-[420px] space-y-6">
        <div className="space-y-1.5">
          <p className="eyebrow text-primary/80">Operator registration</p>
          <h1 className="text-2xl font-semibold tracking-tight">Create your account</h1>
          <p className="text-sm text-muted-foreground">
            Accounts are scoped to you. Administrators can disable registration or provision users directly.
          </p>
        </div>

        <form onSubmit={submit} className="space-y-4" noValidate>
          <Field label="Full name" htmlFor="full_name" required>
            <Input id="full_name" value={fullName} onChange={(event) => setFullName(event.target.value)} autoComplete="name" placeholder="Alex Operator" />
          </Field>
          <Field label="Email address" htmlFor="email" required>
            <Input id="email" type="email" value={email} onChange={(event) => setEmail(event.target.value)} autoComplete="email" placeholder="operator@your-team.com" />
          </Field>
          <Field label="Password" htmlFor="password" required>
            <Input id="password" type="password" value={password} onChange={(event) => setPassword(event.target.value)} autoComplete="new-password" placeholder="Use a unique passphrase" />
          </Field>

          <ul className="grid grid-cols-2 gap-1.5" aria-label="Password requirements">
            {checks.map((check) => {
              const ok = check.test(password);
              return (
                <li key={check.key} className={`flex items-center gap-1.5 text-[11px] ${ok ? "text-emerald-300" : "text-muted-foreground/70"}`}>
                  {ok ? <Check className="size-3" /> : <X className="size-3" />}
                  {check.label}
                </li>
              );
            })}
          </ul>

          <Field label="Confirm password" htmlFor="confirm" required error={confirm && confirm !== password ? "Passwords do not match" : undefined}>
            <Input id="confirm" type="password" value={confirm} onChange={(event) => setConfirm(event.target.value)} autoComplete="new-password" />
          </Field>

          {error ? (
            <p role="alert" className="rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">
              {error}
            </p>
          ) : null}

          <Button type="submit" className="w-full" size="lg" loading={loading} disabled={!valid}>
            Create account <ArrowRight className="size-4" />
          </Button>
        </form>

        <p className="text-center text-xs text-muted-foreground">
          Already registered?{" "}
          <Link to="/login" className="font-medium text-primary hover:underline">
            Sign in
          </Link>
        </p>
      </div>
    </AuthLayout>
  );
}
