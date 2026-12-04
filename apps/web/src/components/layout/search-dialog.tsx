import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { ArrowRight, Boxes, CornerDownLeft, Search } from "lucide-react";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Spinner } from "@/components/ui/feedback";
import { ToolIcon } from "@/components/tool-icon";
import { searchablePages } from "@/components/layout/nav-config";
import { useTools } from "@/lib/queries";
import { cn } from "@/lib/utils";

export function SearchDialog({
  open,
  onOpenChange,
  initialQuery = "",
  quickLaunch = false,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  initialQuery?: string;
  quickLaunch?: boolean;
}) {
  const [query, setQuery] = useState(initialQuery);
  const navigate = useNavigate();
  const { data: tools, isLoading } = useTools();

  useEffect(() => {
    if (open) setQuery(initialQuery);
  }, [open, initialQuery]);

  const needle = query.trim().toLowerCase();
  const pages = useMemo(
    () =>
      searchablePages.filter(
        (page) => !needle || page.label.toLowerCase().includes(needle) || page.keywords.includes(needle),
      ),
    [needle],
  );
  const toolResults = useMemo(() => {
    const source = tools ?? [];
    const filtered = needle
      ? source.filter(
          (tool) =>
            tool.name.toLowerCase().includes(needle) ||
            tool.description.toLowerCase().includes(needle) ||
            tool.category_name.toLowerCase().includes(needle) ||
            tool.tags.some((tag) => tag.includes(needle)),
        )
      : source.filter((tool) => tool.status === "available").slice(0, 6);
    return filtered.slice(0, 8);
  }, [tools, needle]);

  function go(href: string) {
    onOpenChange(false);
    navigate(href);
  }

  const firstResult = toolResults[0] ? `/tools/${toolResults[0].id}` : pages[0]?.href ?? "/tools";

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-xl p-0" onKeyDown={(event) => {
        if (event.key === "Enter" && !event.shiftKey) {
          event.preventDefault();
          go(firstResult);
        }
      }}>
        <DialogHeader className="mb-0 border-b border-border/70 p-4">
          <DialogTitle>{quickLaunch ? "Quick launch" : "Search SudoDesk"}</DialogTitle>
          <DialogDescription>
            {quickLaunch ? "Jump straight into an available security tool." : "Find tools, categories and application pages."}
          </DialogDescription>
        </DialogHeader>
        <div className="flex items-center gap-2 border-b border-border/70 px-4 py-3">
          <Search className="size-4 shrink-0 text-muted-foreground" />
          <Input
            autoFocus
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder={quickLaunch ? "Search tools…" : "Search tools, categories, pages…"}
            className="h-8 border-0 bg-transparent p-0 shadow-none focus-visible:ring-0"
            aria-label="Search"
          />
          {isLoading ? <Spinner /> : null}
        </div>
        <div className="max-h-[52vh] overflow-y-auto p-2">
          {toolResults.length > 0 ? (
            <div className="mb-2">
              <p className="px-2 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground/70">Tools</p>
              {toolResults.map((tool) => (
                <button
                  key={tool.id}
                  type="button"
                  onClick={() => go(`/tools/${tool.id}`)}
                  className={cn(
                    "flex w-full items-center gap-3 rounded-md px-2.5 py-2 text-left transition-colors hover:bg-white/[0.05]",
                  )}
                >
                  <span className="grid size-8 shrink-0 place-items-center rounded-md border border-border/70 bg-surface text-primary">
                    <ToolIcon name={tool.icon} className="size-4" />
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-[13px] font-medium">{tool.name}</span>
                    <span className="block truncate text-[11px] text-muted-foreground">{tool.category_name}</span>
                  </span>
                  <Badge variant={tool.status === "available" ? "success" : "secondary"}>{tool.status}</Badge>
                </button>
              ))}
            </div>
          ) : null}

          {pages.length > 0 ? (
            <div>
              <p className="px-2 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground/70">Pages</p>
              {pages.slice(0, 8).map((page) => (
                <button
                  key={page.href}
                  type="button"
                  onClick={() => go(page.href)}
                  className="flex w-full items-center gap-3 rounded-md px-2.5 py-2 text-left transition-colors hover:bg-white/[0.05]"
                >
                  <span className="grid size-8 shrink-0 place-items-center rounded-md border border-border/70 bg-surface text-muted-foreground">
                    <Boxes className="size-4" />
                  </span>
                  <span className="flex-1 text-[13px]">{page.label}</span>
                  <ArrowRight className="size-3.5 text-muted-foreground/60" />
                </button>
              ))}
            </div>
          ) : null}

          {!isLoading && toolResults.length === 0 && pages.length === 0 ? (
            <p className="px-4 py-8 text-center text-xs text-muted-foreground">No matches for “{query}”.</p>
          ) : null}
        </div>
        <div className="flex items-center justify-between border-t border-border/70 px-4 py-2 text-[10.5px] text-muted-foreground/70">
          <span className="inline-flex items-center gap-1.5">
            <CornerDownLeft className="size-3" /> Enter to open first result
          </span>
          <span>Esc to close</span>
        </div>
      </DialogContent>
    </Dialog>
  );
}
