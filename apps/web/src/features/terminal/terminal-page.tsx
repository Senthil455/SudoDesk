import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Eraser, Maximize2, Plus, RefreshCw, TerminalSquare, X, Wifi, WifiOff } from "lucide-react";
import { PageHeader } from "@/components/layout/page-header";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/feedback";
import { TerminalPane, type TerminalConnection, type TerminalHandle } from "@/features/terminal/terminal-pane";
import { api, ApiError } from "@/lib/api";
import { queryKeys, useTerminalSessions } from "@/lib/queries";
import { formatDate } from "@/lib/utils";
import type { TerminalSession } from "@/types";

export default function TerminalPage() {
  const { data, isLoading, isError, error, refetch } = useTerminalSessions();
  const client = useQueryClient();
  const [openIds, setOpenIds] = useState<string[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [statuses, setStatuses] = useState<Record<string, TerminalConnection>>({});
  const [creating, setCreating] = useState(false);
  const handles = useRef<Record<string, TerminalHandle>>({});
  const panelRef = useRef<HTMLDivElement>(null);

  const sessions = useMemo(() => data?.items ?? [], [data]);
  const activeSessions = sessions.filter((session) => session.status === "active");
  const openSessions = openIds
    .map((id) => sessions.find((session) => session.id === id))
    .filter((session): session is TerminalSession => Boolean(session));
  const activeSession = sessions.find((session) => session.id === activeId) ?? null;

  useEffect(() => {
    if (!activeId && openSessions.length > 0) setActiveId(openSessions[0].id);
  }, [activeId, openSessions]);

  const onStatusChange = useCallback((id: string, status: TerminalConnection) => {
    setStatuses((previous) => (previous[id] === status ? previous : { ...previous, [id]: status }));
  }, []);

  function openSession(session: TerminalSession) {
    setOpenIds((previous) => (previous.includes(session.id) ? previous : [...previous, session.id]));
    setActiveId(session.id);
  }

  async function createSession() {
    setCreating(true);
    try {
      const session = await api.post<TerminalSession>("/terminal/sessions", { name: `Terminal ${activeSessions.length + 1}` });
      await client.invalidateQueries({ queryKey: queryKeys.terminals });
      openSession(session);
      toast.success("Terminal session created");
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : "Could not create a terminal session");
    } finally {
      setCreating(false);
    }
  }

  async function closeSession(sessionId: string) {
    try {
      await api.delete(`/terminal/sessions/${sessionId}`);
      setOpenIds((previous) => previous.filter((id) => id !== sessionId));
      if (activeId === sessionId) {
        const next = openIds.find((id) => id !== sessionId) ?? null;
        setActiveId(next);
      }
      await client.invalidateQueries({ queryKey: queryKeys.terminals });
      toast.success("Terminal session closed");
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : "Could not close the session");
    }
  }

  function fullscreen() {
    const element = panelRef.current;
    if (!element) return;
    if (document.fullscreenElement) void document.exitFullscreen();
    else void element.requestFullscreen().catch(() => toast.error("Fullscreen is not available in this browser"));
  }

  if (isError) {
    return (
      <ErrorState
        title="Terminal unavailable"
        description={error instanceof Error ? error.message : "Could not reach the terminal service."}
        onRetry={() => refetch()}
      />
    );
  }

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Isolated environment"
        title="Browser terminal"
        description="A per-user, sandboxed Linux-style workspace. Sessions expire automatically and every command is audited."
        actions={
          <Button onClick={() => void createSession()} loading={creating}>
            <Plus className="size-4" /> New terminal
          </Button>
        }
      />

      {isLoading ? (
        <div className="grid gap-4 lg:grid-cols-[260px_1fr]">
          <Skeleton className="h-[520px] w-full" />
          <Skeleton className="h-[520px] w-full" />
        </div>
      ) : (
        <div className="grid gap-4 lg:grid-cols-[260px_1fr]">
          <aside className="panel h-fit p-3">
            <div className="flex items-center justify-between px-1 pb-2">
              <p className="text-[10.5px] font-semibold uppercase tracking-wider text-muted-foreground">Sessions</p>
              <Badge variant="secondary">{activeSessions.length}/3</Badge>
            </div>
            <div className="space-y-1.5">
              {sessions.length === 0 ? (
                <p className="px-1 py-4 text-center text-[11px] text-muted-foreground">No terminal sessions yet.</p>
              ) : (
                sessions.map((session) => {
                  const connection = statuses[session.id];
                  return (
                    <button
                      key={session.id}
                      type="button"
                      onClick={() => openSession(session)}
                      className={`w-full rounded-md border px-2.5 py-2 text-left transition-colors ${
                        session.id === activeId ? "border-primary/30 bg-primary/[0.07]" : "border-border/60 bg-surface/40 hover:border-border"
                      }`}
                    >
                      <div className="flex items-center gap-2">
                        <TerminalSquare className="size-3.5 text-primary" />
                        <span className="min-w-0 flex-1 truncate text-[11.5px] font-medium">{session.name}</span>
                        {connection === "connected" ? (
                          <Wifi className="size-3 text-emerald-400" />
                        ) : session.status !== "active" ? (
                          <WifiOff className="size-3 text-muted-foreground/50" />
                        ) : null}
                      </div>
                      <p className="mt-0.5 text-[10px] text-muted-foreground/70">
                        {session.mode} · {formatDate(session.created_at, false)}
                      </p>
                    </button>
                  );
                })
              )}
            </div>
            <div className="mt-3 rounded-md border border-border/60 bg-surface/40 p-2.5 text-[10px] leading-relaxed text-muted-foreground">
              Sessions are limited to three concurrent instances and expire automatically. The sandbox has no host
              filesystem, Docker socket or backend secrets.
            </div>
          </aside>

          <section ref={panelRef} className="panel flex min-h-[520px] flex-col overflow-hidden bg-[#080C11]">
            <div className="flex items-center gap-2 border-b border-border/70 bg-surface/40 px-3 py-2">
              <div className="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto">
                {openSessions.length === 0 ? (
                  <span className="text-[11px] text-muted-foreground">No open terminals</span>
                ) : (
                  openSessions.map((session) => (
                    <button
                      key={session.id}
                      type="button"
                      onClick={() => setActiveId(session.id)}
                      className={`flex shrink-0 items-center gap-1.5 rounded-md border px-2 py-1 text-[11px] transition-colors ${
                        session.id === activeId
                          ? "border-primary/30 bg-primary/10 text-primary"
                          : "border-transparent text-muted-foreground hover:bg-white/5"
                      }`}
                    >
                      <span className={`size-1.5 rounded-full ${
                        statuses[session.id] === "connected" ? "bg-emerald-400" : statuses[session.id] === "error" ? "bg-red-400" : "bg-amber-400"
                      }`} />
                      {session.name}
                      <span
                        role="button"
                        tabIndex={0}
                        className="ml-0.5 rounded p-0.5 hover:bg-white/10"
                        onClick={(event) => {
                          event.stopPropagation();
                          void closeSession(session.id);
                        }}
                        onKeyDown={(event) => {
                          if (event.key === "Enter") {
                            event.stopPropagation();
                            void closeSession(session.id);
                          }
                        }}
                        aria-label={`Close ${session.name}`}
                      >
                        <X className="size-3" />
                      </span>
                    </button>
                  ))
                )}
              </div>
              <div className="flex shrink-0 items-center gap-1">
                <Badge variant={activeSession && statuses[activeSession.id] === "connected" ? "success" : "warning"}>
                  {activeSession ? statuses[activeSession.id] ?? "connecting" : "idle"}
                </Badge>
                <Button variant="ghost" size="icon-sm" aria-label="Clear terminal" title="Clear" onClick={() => activeId && handles.current[activeId]?.clear()}>
                  <Eraser className="size-3.5" />
                </Button>
                <Button variant="ghost" size="icon-sm" aria-label="Reconnect terminal" title="Reconnect" onClick={() => refetch()}>
                  <RefreshCw className="size-3.5" />
                </Button>
                <Button variant="ghost" size="icon-sm" aria-label="Fullscreen" title="Fullscreen" onClick={fullscreen}>
                  <Maximize2 className="size-3.5" />
                </Button>
              </div>
            </div>

            <div className="min-h-0 flex-1 p-1.5">
              {openSessions.length === 0 ? (
                <EmptyState
                  icon={TerminalSquare}
                  title="Start an isolated shell"
                  description="Create a session to launch a sandboxed Linux-style terminal. Existing sessions are listed on the left."
                  action={
                    <Button size="sm" onClick={() => void createSession()} loading={creating}>
                      <Plus className="size-3.5" /> New terminal
                    </Button>
                  }
                  className="h-full justify-center text-[#94A3B8]"
                />
              ) : (
                openSessions.map((session) => (
                  <div key={session.id} className="h-full min-h-[440px]">
                    <TerminalPane
                      sessionId={session.id}
                      active={session.id === activeId}
                      onStatusChange={(status) => onStatusChange(session.id, status)}
                      onReady={(handle) => {
                        handles.current[session.id] = handle;
                      }}
                    />
                  </div>
                ))
              )}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
