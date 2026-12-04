import { useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { FileUp, Loader2, Paperclip, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/input";
import { api, ApiError } from "@/lib/api";
import { queryKeys, useFiles } from "@/lib/queries";
import { formatBytes, formatDate } from "@/lib/utils";
import type { UploadedFile } from "@/types";

export function FileField({
  value,
  onChange,
  disabled,
}: {
  value: string;
  onChange: (fileId: string) => void;
  disabled?: boolean;
}) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [uploading, setUploading] = useState(false);
  const { data: files, isLoading } = useFiles();
  const client = useQueryClient();

  async function upload(file: File) {
    setUploading(true);
    try {
      const form = new FormData();
      form.append("file", file);
      const uploaded = await api.upload<UploadedFile>("/files", form);
      await client.invalidateQueries({ queryKey: queryKeys.files });
      onChange(uploaded.id);
      toast.success(`${uploaded.original_name} uploaded`);
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Upload failed");
    } finally {
      setUploading(false);
      if (inputRef.current) inputRef.current.value = "";
    }
  }

  async function remove(fileId: string) {
    try {
      await api.delete(`/files/${fileId}`);
      await client.invalidateQueries({ queryKey: queryKeys.files });
      if (value === fileId) onChange("");
      toast.success("File deleted");
    } catch (error) {
      toast.error(error instanceof ApiError ? error.message : "Could not delete file");
    }
  }

  const selected = files?.find((file) => file.id === value);

  return (
    <div className="space-y-2">
      <div className="flex gap-2">
        <Select
          value={value}
          onChange={(event) => onChange(event.target.value)}
          disabled={disabled || isLoading}
          aria-label="Select uploaded file"
          className="min-w-0 flex-1"
        >
          <option value="">{isLoading ? "Loading files…" : "Select an uploaded file"}</option>
          {(files ?? []).map((file) => (
            <option key={file.id} value={file.id}>
              {file.original_name} · {formatBytes(file.size_bytes)}
            </option>
          ))}
        </Select>
        <input
          ref={inputRef}
          type="file"
          className="sr-only"
          onChange={(event) => {
            const file = event.target.files?.[0];
            if (file) void upload(file);
          }}
        />
        <Button type="button" variant="outline" size="sm" onClick={() => inputRef.current?.click()} disabled={uploading || disabled}>
          {uploading ? <Loader2 className="size-3.5 animate-spin" /> : <FileUp className="size-3.5" />} Upload
        </Button>
      </div>

      {selected ? (
        <div className="flex flex-wrap items-center gap-2 rounded-md border border-border/60 bg-surface/50 px-3 py-2 text-[10.5px] text-muted-foreground">
          <Paperclip className="size-3" />
          <span className="font-medium text-foreground/90">{selected.original_name}</span>
          <span>{formatBytes(selected.size_bytes)}</span>
          <span>· {formatDate(selected.created_at)}</span>
          <span className="font-mono text-[9.5px] text-muted-foreground/60">sha256 {selected.sha256.slice(0, 16)}…</span>
          <Button
            type="button"
            variant="ghost"
            size="icon-sm"
            className="ml-auto"
            onClick={() => void remove(selected.id)}
            aria-label="Delete uploaded file"
          >
            <Trash2 className="size-3 text-muted-foreground" />
          </Button>
        </div>
      ) : null}
      <p className="text-[10.5px] leading-relaxed text-muted-foreground/70">
        Files are stored in the isolated analysis area, hashed on upload and never served back as executables.
      </p>
    </div>
  );
}
