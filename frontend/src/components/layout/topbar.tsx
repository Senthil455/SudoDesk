import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import {
  Activity,
  Bell,
  ChevronDown,
  CircleUser,
  Command,
  LogOut,
  Menu,
  Play,
  Search,
  Settings,
  ShieldCheck,
  Zap,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown";
import { SearchDialog } from "@/components/layout/search-dialog";
import { api } from "@/lib/api";
import { useDashboard } from "@/lib/queries";
import { useAuthStore } from "@/store/auth";
import { initials, relativeTime } from "@/lib/utils";

export function Topbar({ onOpenMobileNav }: { onOpenMobileNav: () => void }) {
  const [searchOpen, setSearchOpen] = useState(false);
  const [quickOpen, setQuickOpen] = useState(false);
  const user = useAuthStore((state) => state.user);
  const clear = useAuthStore((state) => state.clear);
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { data: dashboard } = useDashboard();

  useEffect(() => {
    function onKey(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setSearchOpen(true);
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const running = dashboard?.stats.running_jobs ?? 0;
  const failedJobs = (dashboard?.recent_jobs ?? []).filter((job) => job.status === "failed");
  const degraded = dashboard
    ? [dashboard.system.database, dashboard.system.redis, dashboard.system.worker, dashboard.system.terminal].filter(
        (service) => service.status !== "healthy",
      )
    : [];
  const notificationCount = failedJobs.length + degraded.length;

  async function signOut() {
    try {
      await api.post("/auth/logout");
    } catch {
      // Session may already be gone; still clear local state.
    }
    clear();
    queryClient.clear();
    toast.success("Signed out");
    navigate("/login", { replace: true });
  }

  return (
    <header className="sticky top-0 z-30 flex h-16 shrink-0 items-center gap-3 border-b border-border/70 bg-background/85 px-4 backdrop-blur-md sm:px-6">
      <Button variant="ghost" size="icon" className="lg:hidden" onClick={onOpenMobileNav} aria-label="Open navigation">
        <Menu className="size-5" />
      </Button>

      <button
        type="button"
        onClick={() => setSearchOpen(true)}
        className="group flex h-9 min-w-0 flex-1 items-center gap-2.5 rounded-md border border-border/70 bg-surface/60 px-3 text-left text-xs text-muted-foreground transition-colors hover:border-border hover:text-foreground sm:max-w-md"
      >
        <Search className="size-4 shrink-0" />
        <span className="truncate">Search tools, pages, categories…</span>
        <kbd className="ml-auto hidden items-center gap-0.5 rounded border border-border/80 bg-background px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground sm:inline-flex">
          <Command className="size-2.5" />K
        </kbd>
      </button>

      <div className="ml-auto flex items-center gap-1.5">
        <Button variant="outline" size="sm" className="hidden gap-1.5 sm:inline-flex" onClick={() => setQuickOpen(true)}>
          <Zap className="size-3.5 text-primary" />
          Quick launch
        </Button>
        <Button
          variant="ghost"
          size="icon"
          className="sm:hidden"
          onClick={() => setQuickOpen(true)}
          aria-label="Quick launch"
        >
          <Zap className="size-4" />
        </Button>

        <Link
          to="/jobs"
          className="hidden h-8 items-center gap-1.5 rounded-full border border-border/70 px-2.5 text-[11px] font-medium text-muted-foreground transition-colors hover:border-primary/40 hover:text-foreground sm:inline-flex"
          title="Running jobs"
        >
          <span className={`size-1.5 rounded-full ${running > 0 ? "animate-pulse bg-primary" : "bg-muted-foreground/50"}`} />
          {running} running
        </Link>

        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="ghost" size="icon" className="relative" aria-label="Notifications">
              <Bell className="size-[18px]" />
              {notificationCount > 0 ? (
                <span className="absolute right-1.5 top-1.5 grid size-4 place-items-center rounded-full bg-primary text-[9px] font-bold text-primary-foreground">
                  {notificationCount > 9 ? "9+" : notificationCount}
                </span>
              ) : null}
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent className="w-80">
            <DropdownMenuLabel>Notifications</DropdownMenuLabel>
            <DropdownMenuSeparator />
            {notificationCount === 0 ? (
              <p className="px-2.5 py-6 text-center text-xs text-muted-foreground">No new notifications.</p>
            ) : (
              <div className="max-h-72 overflow-y-auto">
                {degraded.map((service) => (
                  <DropdownMenuItem key={service.name} onSelect={() => navigate("/")}>
                    <Activity className="size-3.5 text-amber-400" />
                    <span className="flex-1">
                      {service.name} is {service.status}
                      <span className="block text-[10px] text-muted-foreground/70">{service.detail || "Check system status"}</span>
                    </span>
                  </DropdownMenuItem>
                ))}
                {failedJobs.slice(0, 5).map((job) => (
                  <DropdownMenuItem key={job.id} onSelect={() => navigate(`/jobs/${job.id}`)}>
                    <Play className="size-3.5 text-red-400" />
                    <span className="flex-1">
                      {job.tool_name} failed
                      <span className="block text-[10px] text-muted-foreground/70">
                        {job.target ?? "No target"} · {relativeTime(job.finished_at ?? job.created_at)}
                      </span>
                    </span>
                  </DropdownMenuItem>
                ))}
              </div>
            )}
          </DropdownMenuContent>
        </DropdownMenu>

        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="ghost" className="gap-2 px-1.5 pr-2" aria-label="Account menu">
              <span className="grid size-7 place-items-center rounded-full border border-primary/30 bg-primary/10 text-[11px] font-semibold text-primary">
                {initials(user?.full_name)}
              </span>
              <span className="hidden max-w-[120px] truncate text-xs font-medium md:inline">{user?.full_name}</span>
              <ChevronDown className="hidden size-3.5 text-muted-foreground md:block" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent className="min-w-[220px]">
            <div className="px-2.5 py-2">
              <p className="truncate text-xs font-medium">{user?.full_name}</p>
              <p className="truncate text-[10.5px] text-muted-foreground">{user?.email}</p>
            </div>
            <DropdownMenuSeparator />
            <DropdownMenuItem onSelect={() => navigate("/profile")}>
              <CircleUser className="size-3.5" /> Profile
            </DropdownMenuItem>
            <DropdownMenuItem onSelect={() => navigate("/settings")}>
              <Settings className="size-3.5" /> Settings
            </DropdownMenuItem>
            {user?.role === "admin" ? (
              <DropdownMenuItem onSelect={() => navigate("/admin")}>
                <ShieldCheck className="size-3.5" /> Admin console
              </DropdownMenuItem>
            ) : null}
            <DropdownMenuSeparator />
            <DropdownMenuItem onSelect={signOut} className="text-red-300 focus:text-red-200">
              <LogOut className="size-3.5" /> Sign out
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>

      <SearchDialog open={searchOpen} onOpenChange={setSearchOpen} />
      <SearchDialog open={quickOpen} onOpenChange={setQuickOpen} quickLaunch initialQuery="" />
    </header>
  );
}
