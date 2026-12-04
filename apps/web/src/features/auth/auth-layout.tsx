import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { Activity, FileText, ShieldCheck, Terminal } from "lucide-react";
import { Logo } from "@/components/brand/logo";

const highlights = [
  { icon: ShieldCheck, title: "Isolated execution", text: "Every assessment runs under explicit target policy and audit logging." },
  { icon: Terminal, title: "One workspace", text: "Network, web, forensics, cryptography and terminal tooling together." },
  { icon: FileText, title: "Traceable results", text: "Jobs, findings and reports stored against your own account." },
];

export function AuthLayout({ children }: { children: ReactNode }) {
  return (
    <div className="grid min-h-screen bg-background lg:grid-cols-[1.05fr_0.95fr]">
      <div className="relative hidden overflow-hidden border-r border-border/60 bg-sidebar lg:flex lg:flex-col">
        <div className="grid-overlay pointer-events-none absolute inset-0 opacity-60" />
        <div className="relative flex flex-1 flex-col justify-between p-10 xl:p-14">
          <Link to="/" aria-label="SudoDesk home">
            <Logo />
          </Link>

          <div className="max-w-lg space-y-8">
            <div className="space-y-3">
              <span className="inline-flex items-center gap-2 rounded-full border border-primary/25 bg-primary/5 px-3 py-1 text-[10.5px] font-semibold uppercase tracking-[0.14em] text-primary">
                <Activity className="size-3" /> Authorized security workbench
              </span>
              <h1 className="text-balance text-4xl font-semibold leading-[1.1] tracking-tight xl:text-[42px]">
                One desk.
                <br />
                <span className="text-primary">Every security tool.</span>
              </h1>
              <p className="max-w-md text-sm leading-relaxed text-muted-foreground">
                A unified workspace for defensive security, lab testing, forensic analysis and reporting — with
                guardrails built into the platform, not bolted on.
              </p>
            </div>

            <div className="space-y-3">
              {highlights.map((item) => (
                <div key={item.title} className="flex gap-3 rounded-lg border border-border/60 bg-card/50 p-3.5">
                  <span className="grid size-9 shrink-0 place-items-center rounded-md border border-primary/20 bg-primary/10 text-primary">
                    <item.icon className="size-4" />
                  </span>
                  <div>
                    <p className="text-[13px] font-medium">{item.title}</p>
                    <p className="mt-0.5 text-[11.5px] leading-relaxed text-muted-foreground">{item.text}</p>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <p className="relative text-[10.5px] leading-relaxed text-muted-foreground/45">
            Only test systems you own or are explicitly authorized to assess. Unauthorized access is illegal.
          </p>
        </div>
      </div>

      <div className="flex min-h-screen flex-col">
        <div className="flex items-center justify-between p-6 lg:hidden">
          <Link to="/" aria-label="SudoDesk home">
            <Logo />
          </Link>
        </div>
        <div className="flex flex-1 items-center justify-center px-5 pb-10 sm:px-8 lg:px-12">{children}</div>
      </div>
    </div>
  );
}
