import { NavLink } from "react-router-dom";
import { ChevronsLeft, ChevronsRight, X } from "lucide-react";
import { Logo, LogoMark } from "@/components/brand/logo";
import { navSections } from "@/components/layout/nav-config";
import { Hint } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";
import { useUIStore } from "@/store/ui";
import { useAuthStore } from "@/store/auth";

interface SidebarProps {
  mobileOpen: boolean;
  onMobileClose: () => void;
}

export function Sidebar({ mobileOpen, onMobileClose }: SidebarProps) {
  const collapsed = useUIStore((state) => state.sidebarCollapsed);
  const toggle = useUIStore((state) => state.toggleSidebar);
  const user = useAuthStore((state) => state.user);

  const content = (
    <aside
      className={cn(
        "flex h-full flex-col border-r border-border/70 bg-sidebar transition-[width] duration-200",
        collapsed ? "w-[68px]" : "w-[248px]",
      )}
      aria-label="Primary navigation"
    >
      <div className={cn("flex h-16 shrink-0 items-center border-b border-border/60", collapsed ? "justify-center px-3" : "justify-between px-4")}>
        <NavLink to="/" onClick={onMobileClose} aria-label="SudoDesk home">
          {collapsed ? <LogoMark className="size-8" /> : <Logo />}
        </NavLink>
        <button
          type="button"
          onClick={onMobileClose}
          className="rounded-md p-1.5 text-muted-foreground hover:bg-white/5 hover:text-foreground lg:hidden"
          aria-label="Close navigation"
        >
          <X className="size-4" />
        </button>
      </div>

      <nav className="scrollbar-thin flex-1 overflow-y-auto px-2 py-3">
        {navSections.map((section) => {
          const items = section.items.filter((item) => !item.adminOnly || user?.role === "admin");
          if (items.length === 0) return null;
          return (
            <div key={section.label} className="mb-4 last:mb-0">
              {collapsed ? (
                <div className="mx-2 mb-2 border-t border-border/50" />
              ) : (
                <p className="px-2.5 pb-1.5 text-[9.5px] font-semibold uppercase tracking-[0.16em] text-muted-foreground/55">
                  {section.label}
                </p>
              )}
              <ul className="space-y-0.5">
                {items.map((item) => {
                  const link = (
                    <NavLink
                      to={item.href}
                      end={item.href === "/"}
                      onClick={onMobileClose}
                      className={({ isActive }) =>
                        cn(
                          "nav-item group",
                          isActive && "nav-item-active",
                          collapsed && "justify-center px-0",
                        )
                      }
                    >
                      <item.icon className="size-[17px] shrink-0" aria-hidden />
                      {!collapsed ? <span className="truncate">{item.label}</span> : null}
                    </NavLink>
                  );
                  return (
                    <li key={item.href}>
                      {collapsed ? <Hint label={item.label}>{link}</Hint> : link}
                    </li>
                  );
                })}
              </ul>
            </div>
          );
        })}
      </nav>

      <div className="shrink-0 border-t border-border/60 p-2">
        <button
          type="button"
          onClick={toggle}
          className="nav-item hidden w-full lg:flex"
          aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
        >
          {collapsed ? <ChevronsRight className="size-[17px]" /> : <ChevronsLeft className="size-[17px]" />}
          {!collapsed ? <span className="text-xs">Collapse</span> : null}
        </button>
        {!collapsed ? (
          <p className="px-2.5 pt-2 text-[10px] leading-relaxed text-muted-foreground/45">
            Authorized testing only. All actions are audited.
          </p>
        ) : null}
      </div>
    </aside>
  );

  return (
    <>
      <div className="hidden lg:block">{content}</div>
      {mobileOpen ? (
        <div className="fixed inset-0 z-50 lg:hidden">
          <div className="absolute inset-0 bg-black/70 backdrop-blur-sm" onClick={onMobileClose} aria-hidden />
          <div className="absolute inset-y-0 left-0">{content}</div>
        </div>
      ) : null}
    </>
  );
}
