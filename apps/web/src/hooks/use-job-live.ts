import { useEffect } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { wsUrl } from "@/lib/api";
import { queryKeys } from "@/lib/queries";
import type { Job, JobLog } from "@/types";

interface JobSocketMessage {
  type: "update" | "closed" | "error";
  job?: Job;
  logs?: JobLog[];
  status?: string;
  message?: string;
}

export function useJobLive(jobId?: string, enabled = true) {
  const client = useQueryClient();

  useEffect(() => {
    if (!jobId || !enabled) return;
    let socket: WebSocket | null = null;
    try {
      socket = new WebSocket(wsUrl(`/jobs/${jobId}/ws`));
    } catch {
      return;
    }

    socket.onmessage = (event) => {
      let message: JobSocketMessage;
      try {
        message = JSON.parse(event.data) as JobSocketMessage;
      } catch {
        return;
      }
      if (message.type === "update" && message.job) {
        client.setQueryData(queryKeys.job(jobId), message.job);
        if (message.logs?.length) {
          client.setQueryData<{ items: JobLog[]; total: number }>(
            queryKeys.jobLogs(jobId),
            (previous) => {
              const merged = new Map<number, JobLog>();
              for (const log of previous?.items ?? []) merged.set(log.sequence, log);
              for (const log of message.logs ?? []) merged.set(log.sequence, log);
              const items = [...merged.values()].sort((a, b) => a.sequence - b.sequence);
              return { items, total: items.length };
            },
          );
        }
      }
      if (message.type === "closed") {
        client.invalidateQueries({ queryKey: queryKeys.job(jobId) });
        client.invalidateQueries({ queryKey: queryKeys.jobLogs(jobId) });
        client.invalidateQueries({ queryKey: ["jobs"] });
        client.invalidateQueries({ queryKey: queryKeys.dashboard });
      }
    };

    return () => {
      socket?.close();
    };
  }, [jobId, enabled, client]);
}
