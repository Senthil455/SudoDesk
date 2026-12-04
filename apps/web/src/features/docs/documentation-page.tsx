import { useEffect, useMemo } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { BookOpen, ExternalLink, ShieldCheck } from "lucide-react";
import { PageHeader } from "@/components/layout/page-header";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ToolIcon } from "@/components/tool-icon";
import { useCategories, useTools } from "@/lib/queries";

const sections = [
  {
    id: "authorization",
    title: "Authorization and target policy",
    body: [
      "SudoDesk is built for systems you own or have explicit written permission to assess. Every active network tool is gated by the server-side lab policy.",
      "The default policy allows loopback, RFC1918 private ranges, link-local addresses and the host suffixes .localhost, .local, .test, .internal and .lan when they cannot be resolved. Public addresses must be added to AUTHORIZED_TARGETS by an administrator.",
      "CIDR targets are checked at both ends of the range, so a wide prefix cannot smuggle public addresses through the policy. DNS names are resolved immediately before execution and blocked if any answer is public.",
      "Tool arguments are never concatenated into a shell string. The backend builds fixed argv arrays and rejects unexpected parameters server-side.",
    ],
  },
  {
    id: "execution",
    title: "Execution model",
    body: [
      "A job is created with a unique ID, validated parameters, and an authorization decision. It is then executed by the worker in inline, local or Celery mode depending on EXECUTION_MODE.",
      "Job states are queued, initializing, running, completed, failed and cancelled. Live updates stream over an authenticated WebSocket; polling remains available as a fallback.",
      "Output is captured with a size limit, timestamps are recorded, and results are stored against the job for reporting. Every tool runs from a built-in engine, so nothing depends on OS packages; checks that cannot observe evidence report nothing rather than guessing.",
    ],
  },
  {
    id: "terminal",
    title: "Browser terminal",
    body: [
      "Terminal sessions are per user, expire automatically, and are limited to three concurrent sessions. With TERMINAL_GATEWAY_URL unset, the backend runs a restricted local emulator; with a gateway configured, it proxies to an isolated Linux container.",
      "The terminal never receives the host filesystem, Docker socket, backend environment variables or database credentials. Commands are audited.",
    ],
  },
  {
    id: "reports",
    title: "Jobs, history and reports",
    body: [
      "Jobs are owner-scoped. Administrators can inspect report listings across users, but users can only generate reports from their own jobs.",
      "Reports support PDF, JSON, CSV and HTML. Content is generated from stored findings and execution metadata only; no findings are fabricated. CSV fields are guarded against spreadsheet formula injection.",
      "Downloads are authorized per request, so a report URL cannot be shared to another account.",
    ],
  },
  {
    id: "api",
    title: "API and automation",
    body: [
      "The FastAPI backend documents its full OpenAPI schema at /docs. All API endpoints require an authenticated session except setup-status, registration, login and password recovery.",
      "Cookie-authenticated mutations require the per-session CSRF token returned by /api/v1/auth/me in the X-CSRF-Token header.",
    ],
  },
];

export default function DocumentationPage() {
  const [params] = useSearchParams();
  const focusTool = params.get("tool");
  const { data: tools } = useTools();
  const { data: categories } = useCategories();

  const grouped = useMemo(() => {
    return (categories ?? []).map((category) => ({
      category,
      tools: (tools ?? []).filter((tool) => tool.category === category.slug),
    }));
  }, [categories, tools]);

  useEffect(() => {
    if (!focusTool) return;
    const element = document.getElementById(`tool-${focusTool}`);
    element?.scrollIntoView({ behavior: "smooth", block: "center" });
  }, [focusTool, tools]);

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Documentation"
        title="Operator handbook"
        description="How SudoDesk executes tools, enforces target policy and stores evidence. Tool-specific notes come from the live registry."
        actions={
          <Button variant="outline" asChild>
            <a href="/docs" target="_blank" rel="noreferrer">
              <ExternalLink className="size-4" /> API docs
            </a>
          </Button>
        }
      />

      <div className="grid gap-4 xl:grid-cols-[1fr_320px]">
        <div className="space-y-4">
          {sections.map((section) => (
            <Card key={section.id} id={section.id}>
              <CardHeader>
                <CardTitle>{section.title}</CardTitle>
              </CardHeader>
              <CardContent className="space-y-2.5 text-[12px] leading-relaxed text-muted-foreground">
                {section.body.map((paragraph) => (
                  <p key={paragraph}>{paragraph}</p>
                ))}
              </CardContent>
            </Card>
          ))}

          <Card>
            <CardHeader>
              <CardTitle className="inline-flex items-center gap-2">
                <BookOpen className="size-4 text-primary" /> Tool reference
              </CardTitle>
              <p className="text-xs text-muted-foreground">
                Capabilities and limitations exactly as registered in the backend catalog.
              </p>
            </CardHeader>
            <CardContent className="space-y-5">
              {grouped.map(({ category, tools: categoryTools }) => (
                <div key={category.slug} className="space-y-2">
                  <h3 className="text-[12px] font-semibold uppercase tracking-wider text-muted-foreground">{category.name}</h3>
                  {categoryTools.map((tool) => (
                    <div
                      key={tool.id}
                      id={`tool-${tool.id}`}
                      className={`rounded-lg border p-3 transition-colors ${
                        focusTool === tool.id ? "border-primary/40 bg-primary/[0.04]" : "border-border/60 bg-surface/40"
                      }`}
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <ToolIcon name={tool.icon} className="size-3.5 text-primary" />
                        <span className="text-[12.5px] font-medium">{tool.name}</span>
                        <StatusBadge status={tool.status} />
                        <Badge variant="outline">v{tool.version}</Badge>
                        <Button variant="ghost" size="sm" asChild className="ml-auto">
                          <Link to={tool.launch_route ?? `/tools/${tool.id}`}>Open</Link>
                        </Button>
                      </div>
                      <p className="mt-1.5 text-[11px] leading-relaxed text-muted-foreground">{tool.description}</p>
                      <p className="mt-1.5 text-[10.5px] leading-relaxed text-muted-foreground/75">{tool.docs_markdown}</p>
                      {tool.status !== "available" ? (
                        <p className="mt-1.5 text-[10.5px] text-amber-300/80">{tool.availability_reason}</p>
                      ) : null}
                    </div>
                  ))}
                  {categoryTools.length === 0 ? (
                    <p className="text-[11px] text-muted-foreground">No tools registered in this category.</p>
                  ) : null}
                </div>
              ))}
            </CardContent>
          </Card>
        </div>

        <aside className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>On this page</CardTitle>
            </CardHeader>
            <CardContent className="space-y-1.5 text-[11.5px]">
              {sections.map((section) => (
                <a key={section.id} href={`#${section.id}`} className="block text-muted-foreground hover:text-primary">
                  {section.title}
                </a>
              ))}
              <a href="#tool-reference" className="block text-muted-foreground hover:text-primary">
                Tool reference
              </a>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="inline-flex items-center gap-2">
                <ShieldCheck className="size-4 text-primary" /> Non-negotiable rules
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-2 text-[11px] leading-relaxed text-muted-foreground">
              <p>Never scan a target you do not own or have written authorization to test.</p>
              <p>Never upload personal data or third-party proprietary material without permission.</p>
              <p>Never use the terminal to attempt host escape, credential theft or lateral movement.</p>
              <p>Treat every finding as sensitive evidence and store reports responsibly.</p>
            </CardContent>
          </Card>
        </aside>
      </div>
    </div>
  );
}
