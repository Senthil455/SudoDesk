import { Link, useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { BookOpen, ExternalLink, Loader2, Play, Star } from "lucide-react";
import type { Tool } from "@/types";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ToolIcon } from "@/components/tool-icon";
import { useToggleFavorite } from "@/lib/queries";
import { cn, titleCase } from "@/lib/utils";

function destination(tool: Tool): string {
  return tool.launch_route ?? `/tools/${tool.id}`;
}

export function ToolCard({ tool, compact = false }: { tool: Tool; compact?: boolean }) {
  const navigate = useNavigate();
  const toggle = useToggleFavorite();

  function onFavorite(event: React.MouseEvent) {
    event.preventDefault();
    event.stopPropagation();
    toggle.mutate(
      { toolId: tool.id, favorite: tool.favorite },
      {
        onSuccess: () => toast.success(tool.favorite ? "Removed from favorites" : "Added to favorites"),
        onError: (error) => toast.error(error instanceof Error ? error.message : "Could not update favorites"),
      },
    );
  }

  return (
    <article
      className={cn(
        "group panel relative flex flex-col p-4 transition-colors hover:border-border/100 hover:bg-card/90",
        compact && "p-3.5",
      )}
    >
      <div className="flex items-start gap-3">
        <span className="grid size-10 shrink-0 place-items-center rounded-lg border border-border/70 bg-surface text-primary">
          <ToolIcon name={tool.icon} className="size-[18px]" />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex items-start justify-between gap-2">
            <Link to={destination(tool)} className="min-w-0">
              <h3 className="truncate text-[13.5px] font-semibold tracking-tight hover:text-primary">{tool.name}</h3>
              <p className="mt-0.5 text-[10.5px] uppercase tracking-wider text-muted-foreground/70">{tool.category_name}</p>
            </Link>
            <div className="flex shrink-0 items-center gap-0.5">
              <Button
                variant="ghost"
                size="icon-sm"
                aria-label={tool.favorite ? "Remove from favorites" : "Add to favorites"}
                onClick={onFavorite}
                disabled={toggle.isPending}
              >
                {toggle.isPending ? (
                  <Loader2 className="size-3.5 animate-spin" />
                ) : (
                  <Star className={cn("size-3.5", tool.favorite ? "fill-primary text-primary" : "text-muted-foreground")} />
                )}
              </Button>
            </div>
          </div>
        </div>
      </div>

      <p className={cn("mt-3 line-clamp-2 text-[11.5px] leading-relaxed text-muted-foreground", compact && "line-clamp-2")}>
        {tool.description}
      </p>

      <div className="mt-3 flex flex-wrap items-center gap-1.5">
        <StatusBadge status={tool.status} />
        <Badge variant="outline">{tool.version}</Badge>
        {tool.requires_authorization ? <Badge variant="warning">Auth required</Badge> : null}
        {tool.danger_level === "high" ? <Badge variant="danger">High impact</Badge> : null}
      </div>

      {tool.status !== "available" ? (
        <p className="mt-3 rounded-md border border-border/60 bg-surface/60 px-2.5 py-2 text-[10.5px] leading-relaxed text-muted-foreground">
          {tool.availability_reason || `${titleCase(tool.status)} in this environment.`}
        </p>
      ) : null}

      <div className="mt-4 flex items-center gap-2 border-t border-border/60 pt-3">
        <Button
          size="sm"
          variant={tool.status === "available" ? "default" : "secondary"}
          className="flex-1"
          onClick={() => navigate(destination(tool))}
        >
          <Play className="size-3.5" /> {tool.status === "available" ? "Open" : "Details"}
        </Button>
        <Button variant="outline" size="icon-sm" asChild aria-label={`${tool.name} documentation`}>
          <Link to={`/documentation?tool=${tool.id}`}>
            <BookOpen className="size-3.5" />
          </Link>
        </Button>
        {tool.launch_route && tool.launch_route !== `/tools/${tool.id}` ? (
          <Button variant="outline" size="icon-sm" asChild aria-label="Open dedicated interface">
            <Link to={tool.launch_route}>
              <ExternalLink className="size-3.5" />
            </Link>
          </Button>
        ) : null}
      </div>
    </article>
  );
}
