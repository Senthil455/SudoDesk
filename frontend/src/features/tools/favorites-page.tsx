import { Link } from "react-router-dom";
import { Star } from "lucide-react";
import { PageHeader } from "@/components/layout/page-header";
import { ToolCard } from "@/components/tool-card";
import { Button } from "@/components/ui/button";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/feedback";
import { useFavorites } from "@/lib/queries";

export default function FavoritesPage() {
  const { data, isLoading, isError, error, refetch } = useFavorites();

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Personal collection"
        title="Favorites"
        description="Tools you have starred for quick access. Favorites are private to your account."
      />

      {isError ? (
        <ErrorState
          title="Favorites unavailable"
          description={error instanceof Error ? error.message : "Could not load favorites."}
          onRetry={() => refetch()}
        />
      ) : isLoading ? (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {Array.from({ length: 3 }).map((_, index) => (
            <Skeleton key={index} className="h-[218px] w-full" />
          ))}
        </div>
      ) : !data?.length ? (
        <EmptyState
          icon={Star}
          title="No favorites yet"
          description="Open the tool registry and star the workspaces you use most."
          action={
            <Button variant="outline" size="sm" asChild>
              <Link to="/tools">Browse tools</Link>
            </Button>
          }
        />
      ) : (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {data.map((tool) => (
            <ToolCard key={tool.id} tool={tool} />
          ))}
        </div>
      )}
    </div>
  );
}
