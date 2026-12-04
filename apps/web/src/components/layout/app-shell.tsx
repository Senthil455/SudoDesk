import { Suspense, useState } from "react";
import { Outlet } from "react-router-dom";
import { Sidebar } from "@/components/layout/sidebar";
import { Topbar } from "@/components/layout/topbar";
import { Spinner } from "@/components/ui/feedback";
import { TooltipProvider } from "@/components/ui/tooltip";

export function AppShell() {
  const [mobileOpen, setMobileOpen] = useState(false);

  return (
    <TooltipProvider delayDuration={200}>
      <div className="flex min-h-screen bg-background">
        <Sidebar mobileOpen={mobileOpen} onMobileClose={() => setMobileOpen(false)} />
        <div className="flex min-w-0 flex-1 flex-col">
          <Topbar onOpenMobileNav={() => setMobileOpen(true)} />
          <main className="min-w-0 flex-1 px-4 py-6 sm:px-6 lg:px-8">
            <div className="mx-auto w-full max-w-[1400px] animate-fade-in">
              <Suspense
                fallback={
                  <div className="flex h-64 items-center justify-center gap-3 text-sm text-muted-foreground">
                    <Spinner /> Loading workspace…
                  </div>
                }
              >
                <Outlet />
              </Suspense>
            </div>
          </main>
          <footer className="border-t border-border/60 px-6 py-4 text-[10.5px] text-muted-foreground/60">
            <div className="mx-auto flex max-w-[1400px] flex-wrap items-center justify-between gap-2">
              <span>SudoDesk · One Desk. Every Security Tool.</span>
              <span>Authorized security testing only. Activity is recorded in the audit log.</span>
            </div>
          </footer>
        </div>
      </div>
    </TooltipProvider>
  );
}
