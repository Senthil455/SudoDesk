import { useEffect, useRef, useState } from "react";
import { Terminal as XTerm } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import { wsUrl } from "@/lib/api";
import { cn } from "@/lib/utils";

export type TerminalConnection = "connecting" | "connected" | "closed" | "error";

export interface TerminalHandle {
  clear: () => void;
  focus: () => void;
}

export function TerminalPane({
  sessionId,
  active,
  onStatusChange,
  onReady,
}: {
  sessionId: string;
  active: boolean;
  onStatusChange: (status: TerminalConnection) => void;
  onReady?: (handle: TerminalHandle) => void;
}) {
  const containerRef = useRef<HTMLDivElement>(null);
  const terminalRef = useRef<XTerm | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const [status, setStatus] = useState<TerminalConnection>("connecting");

  useEffect(() => {
    onStatusChange(status);
  }, [status, onStatusChange]);

  useEffect(() => {
    if (!containerRef.current) return;
    const terminal = new XTerm({
      cursorBlink: true,
      fontSize: 13,
      fontFamily: '"JetBrains Mono", ui-monospace, SFMono-Regular, monospace',
      lineHeight: 1.3,
      scrollback: 4000,
      allowProposedApi: false,
      theme: {
        background: "#080C11",
        foreground: "#d7e1ea",
        cursor: "#00E599",
        cursorAccent: "#080C11",
        selectionBackground: "rgba(0, 229, 153, 0.22)",
        black: "#0B0F14",
        red: "#EF4444",
        green: "#22C55E",
        yellow: "#F59E0B",
        blue: "#60A5FA",
        magenta: "#C084FC",
        cyan: "#22D3EE",
        white: "#F1F5F9",
        brightBlack: "#64748B",
        brightRed: "#F87171",
        brightGreen: "#4ADE80",
        brightYellow: "#FBBF24",
        brightBlue: "#93C5FD",
        brightMagenta: "#D8B4FE",
        brightCyan: "#67E8F9",
        brightWhite: "#FFFFFF",
      },
    });
    const fit = new FitAddon();
    terminal.loadAddon(fit);
    terminal.open(containerRef.current);
    terminalRef.current = terminal;
    fitRef.current = fit;
    onReady?.({ clear: () => terminal.clear(), focus: () => terminal.focus() });
    terminal.writeln("\x1b[38;5;42mSudoDesk isolated terminal\x1b[0m");
    terminal.writeln("\x1b[38;5;244mConnecting to session…\x1b[0m\r\n");

    let socket: WebSocket | null = null;
    let disposed = false;
    try {
      socket = new WebSocket(wsUrl(`/terminal/sessions/${sessionId}/ws`));
      socket.onopen = () => {
        if (disposed) return;
        setStatus("connected");
        requestAnimationFrame(() => {
          try {
            fit.fit();
            socket?.send(JSON.stringify({ type: "resize", cols: terminal.cols, rows: terminal.rows }));
          } catch {
            // Ignore fit errors during layout.
          }
        });
      };
      socket.onmessage = (event) => {
        if (typeof event.data === "string") terminal.write(event.data);
      };
      socket.onerror = () => !disposed && setStatus("error");
      socket.onclose = () => {
        if (disposed) return;
        setStatus("closed");
        terminal.writeln("\r\n\x1b[38;5;208m[session closed]\x1b[0m");
      };
    } catch {
      setStatus("error");
    }

    const dataSubscription = terminal.onData((data) => {
      if (socket?.readyState === WebSocket.OPEN) socket.send(data);
    });

    const resizeObserver = new ResizeObserver(() => {
      if (!containerRef.current) return;
      try {
        fit.fit();
      } catch {
        // Ignore transient sizing failures.
      }
    });
    resizeObserver.observe(containerRef.current);

    return () => {
      disposed = true;
      resizeObserver.disconnect();
      dataSubscription.dispose();
      socket?.close();
      terminal.dispose();
      terminalRef.current = null;
      fitRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sessionId]);

  useEffect(() => {
    if (!active) return;
    const timer = window.setTimeout(() => {
      try {
        fitRef.current?.fit();
      } catch {
        // Ignore.
      }
    }, 60);
    return () => window.clearTimeout(timer);
  }, [active]);

  return (
    <div className={cn("h-full w-full rounded-lg border border-border/70 bg-[#080C11] p-2", active ? "block" : "hidden")}>
      <div ref={containerRef} className="h-full w-full" />
    </div>
  );
}
