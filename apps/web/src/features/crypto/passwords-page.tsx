import { ShieldAlert, ShieldCheck } from "lucide-react";
import { PageHeader } from "@/components/layout/page-header";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { IdentifyPanel, PasswordStrengthPanel } from "@/features/crypto/panels";

export default function PasswordsPage() {
  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Password security"
        title="Password & hash analysis"
        description="Assess passphrase quality, identify hash formats and run bounded dictionary audits with the built-in John/Hashcat-compatible engine."
      />

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Passphrase strength</CardTitle>
            <p className="text-xs leading-relaxed text-muted-foreground">
              Entropy, pattern detection and policy checks run in memory. The value is never stored, logged or included
              in audit records.
            </p>
          </CardHeader>
          <CardContent>
            <PasswordStrengthPanel />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Hash identification</CardTitle>
            <p className="text-xs leading-relaxed text-muted-foreground">
              Heuristic matching for common hash formats. Use it to understand a hash — not to recover credentials you
              are not authorized to audit.
            </p>
          </CardHeader>
          <CardContent>
            <IdentifyPanel />
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-3 md:grid-cols-2">
        <div className="flex gap-3 rounded-lg border border-emerald-500/25 bg-emerald-500/[0.06] p-4">
          <ShieldCheck className="mt-0.5 size-4 shrink-0 text-emerald-300" />
          <div className="text-[11.5px] leading-relaxed text-emerald-100/80">
            <p className="font-medium text-emerald-200">Permitted use</p>
            <p className="mt-1">Your own hashes, authorized lab datasets and password policy reviews for systems you operate.</p>
          </div>
        </div>
        <div className="flex gap-3 rounded-lg border border-amber-500/25 bg-amber-500/[0.06] p-4">
          <ShieldAlert className="mt-0.5 size-4 shrink-0 text-amber-300" />
          <div className="text-[11.5px] leading-relaxed text-amber-100/80">
            <p className="font-medium text-amber-200">Bounded by design</p>
            <p className="mt-1">
              The built-in engine only accepts an uploaded hash file plus the bundled common wordlist. Rule-based,
              mask and GPU attacks are not exposed, and recovered values are masked.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
