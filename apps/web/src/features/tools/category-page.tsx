import { Link, useParams } from "react-router-dom";
import { ArrowLeft, Boxes } from "lucide-react";
import { PageHeader } from "@/components/layout/page-header";
import { ToolCard } from "@/components/tool-card";
import { ToolIcon } from "@/components/tool-icon";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/feedback";
import { useCategories, useTools } from "@/lib/queries";

export default function CategoryPage() {
  const { slug = "" } = useParams();
  const { data: categories } = useCategories();
  const category = categories?.find((item) => item.slug === slug);
  const { data, isLoading, isError, error, refetch } = useTools({ category: slug });

  return (
    <div className="space-y-5">
      <Button variant="ghost" size="sm" asChild className="-ml-2">
        <Link to="/tools">
          <ArrowLeft className="size-3.5" /> All tools
        </Link>
      </Button>

      <PageHeader
        eyebrow={category ? `${category.available_count} of ${category.tool_count} available` : "Category"}
        title={category?.name ?? "Security domain"}
        description={category?.description ?? "Tools registered in this security domain."}
        actions={
          category ? (
            <span className="grid size-11 place-items-center rounded-xl border border-primary/20 bg-primary/10 text-primary">
              <ToolIcon name={category.icon} className="size-5" />
            </span>
          ) : null
        }
      />

      {isError ? (
        <ErrorState
          title="Category unavailable"
          description={error instanceof Error ? error.message : "Could not load tools for this category."}
          onRetry={() => refetch()}
        />
      ) : isLoading ? (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {Array.from({ length: 4 }).map((_, index) => (
            <Skeleton key={index} className="h-[218px] w-full" />
          ))}
        </div>
      ) : !data?.length ? (
        <EmptyState
          icon={Boxes}
          title="No tools in this category"
          description="This category currently has no registered tools on this deployment."
          action={
            <Button variant="outline" size="sm" asChild>
              <Link to="/tools">View the full registry</Link>
            </Button>
          }
        />
      ) : (
        <>
          <div className="flex items-center gap-2">
            <Badge variant="secondary">{data.length} registered</Badge>
            <Badge variant="success">{data.filter((tool) => tool.status === "available").length} available</Badge>
            <Badge variant="danger">{data.filter((tool) => tool.status === "unavailable").length} unavailable</Badge>
            <Badge variant="warning">{data.filter((tool) => tool.status === "planned").length} planned</Badge>
            {data.some((tool) => tool.status === "disabled") ? (
              <Badge variant="secondary">
                {data.filter((tool) => tool.status === "disabled").length} disabled
              </Badge>
            ) : null}
          </div>
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {data.map((tool) => (
              <ToolCard key={tool.id} tool={tool} />
            ))}
          </div>
        </>
      )}
    </div>
  );
}
