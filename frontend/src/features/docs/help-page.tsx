import { Link } from "react-router-dom";
import { Activity, BookOpen, HelpCircle, LifeBuoy, ServerCog, ShieldAlert, TerminalSquare } from "lucide-react";
import { PageHeader } from "@/components/layout/page-header";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { useSystemStatus } from "@/lib/queries";
import { formatDate } from "@/lib/utils";

const faqs = [
  {
    question: "Why is a tool marked unavailable?",
    answer:
      "The backend reports availability from the worker's real capability probe. Native tools need their Python runtime; binary tools need the corresponding executable installed in the worker image. Planned integrations are explicitly labelled and cannot be executed.",
  },
  {
    question: "Why is my target blocked by the lab policy?",
    answer:
      "Active scans are restricted to loopback, private networks, lab hostname suffixes and explicitly authorized targets. If you own the public host, an administrator can add it to AUTHORIZED_TARGETS in the admin configuration.",
  },
  {
    question: "Where did my command output go?",
    answer:
      "Open the job from Running Jobs or Scan History. Output, structured summary, findings and logs are stored per job. The tool workspace also shows the latest execution for that tool.",
  },
  {
    question: "Can I use the terminal to access the host?",
    answer:
      "No. The terminal is isolated. Without a configured gateway it runs a restricted emulator inside the backend's terminal workspace; it never has host shell access, Docker socket access or backend credentials.",
  },
  {
    question: "How do I reset my password?",
    answer:
      "Use the forgot password link on the sign-in page. If SMTP is not configured, the reset token is only exposed in development mode and must be delivered by an administrator.",
  },
  {
    question: "Where are reports stored?",
    answer:
      "Reports are generated server-side and stored on disk with a database record owned by your account. Download links are re-authorized on every request.",
  },
];

export default function HelpPage() {
  const system = useSystemStatus();

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Support"
        title="Help & support"
        description="Diagnose common issues and understand the platform's operating boundaries."
        actions={
          <Button variant="outline" asChild>
            <Link to="/documentation">
              <BookOpen className="size-4" /> Read documentation
            </Link>
          </Button>
        }
      />

      <div className="grid gap-4 lg:grid-cols-[1fr_320px]">
        <Card>
          <CardHeader>
            <CardTitle className="inline-flex items-center gap-2">
              <HelpCircle className="size-4 text-primary" /> Frequently asked questions
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            {faqs.map((faq) => (
              <details key={faq.question} className="group rounded-md border border-border/60 bg-surface/40 px-3 py-2.5">
                <summary className="cursor-pointer list-none text-[12px] font-medium marker:hidden">
                  <span className="inline-flex items-center gap-2">
                    <HelpCircle className="size-3.5 text-muted-foreground" />
                    {faq.question}
                  </span>
                </summary>
                <p className="mt-2 pl-5 text-[11px] leading-relaxed text-muted-foreground">{faq.answer}</p>
              </details>
            ))}
          </CardContent>
        </Card>

        <div className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="inline-flex items-center gap-2">
                <Activity className="size-4 text-primary" /> Service status
              </CardTitle>
              <p className="text-xs text-muted-foreground">
                {system.data ? `Checked ${formatDate(system.data.checked_at)}` : "Checking the backend…"}
              </p>
            </CardHeader>
            <CardContent className="space-y-1.5 text-[11.5px]">
              {system.data
                ? [system.data.database, system.data.redis, system.data.worker, system.data.terminal].map((service) => (
                    <div key={service.name} className="flex items-center justify-between rounded border border-border/60 bg-surface/50 px-2.5 py-1.5">
                      <span className="capitalize text-muted-foreground">{service.name}</span>
                      <Badge variant={service.status === "healthy" ? "success" : "warning"}>{service.status}</Badge>
                    </div>
                  ))
                : null}
              {system.isError ? (
                <p className="rounded border border-red-500/30 bg-red-500/10 p-2.5 text-red-300">
                  The backend could not be reached. Check that the API container is running and healthy.
                </p>
              ) : null}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="inline-flex items-center gap-2">
                <ServerCog className="size-4 text-primary" /> Troubleshooting
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-2.5 text-[11px] leading-relaxed text-muted-foreground">
              <p>
                <span className="font-medium text-foreground">Sign-in loops:</span> confirm cookies are enabled and the
                frontend is served over the same origin as the API (or that the dev proxy is active).
              </p>
              <p>
                <span className="font-medium text-foreground">Redis unavailable:</span> health shows degraded; inline
                execution still works in development, but queued workers need Redis.
              </p>
              <p>
                <span className="font-medium text-foreground">Permission denied:</span> some actions (admin console,
                audit logs, tool management) require the admin role.
              </p>
            </CardContent>
          </Card>

          <div className="flex items-start gap-2 rounded-lg border border-red-500/25 bg-red-500/[0.06] p-3 text-[10.5px] leading-relaxed text-red-200/80">
            <ShieldAlert className="mt-0.5 size-3.5 shrink-0" />
            If you suspect a security incident, stop testing, preserve the audit log and contact your platform
            administrator. Do not attempt to investigate other users' data.
          </div>

          <Card>
            <CardContent className="flex items-center gap-2 pt-5 text-[11px] text-muted-foreground">
              <TerminalSquare className="size-3.5 text-primary" />
              <Link to="/terminal" className="hover:text-foreground">
                Open the isolated terminal
              </Link>
              <LifeBuoy className="ml-auto size-3.5" />
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
