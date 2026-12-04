import type { ReactNode } from "react";
import { NavLink } from "react-router-dom";
import { Activity, FileClock, LayoutDashboard, ServerCog, Users, Wrench } from "lucide-react";
import { cn } from "@/lib/utils";

const tabs = [
  { label: "Overview", href: "/admin", icon: LayoutDashboard, end: true },
  { label: "Users", href: "/admin/users", icon: Users },
  { label: "Tools", href: "/admin/tools", icon: Wrench },
  { label: "System", href: "/admin/system", icon: ServerCog },
  { label: "Audit", href: "/admin/audit", icon: FileClock },
];

export function AdminTabs() {
  return (
    <div className="flex flex-wrap gap-1 rounded-lg border border-border/70 bg-surface/50 p-1">
      {tabs.map((tab) => (
        <NavLink
          key={tab.href}
          to={tab.href}
          end={tab.end}
          className={({ isActive }) =>
            cn(
              "inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-[11.5px] font-medium transition-colors",
              isActive ? "bg-primary/15 text-primary" : "text-muted-foreground hover:bg-white/[0.04] hover:text-foreground",
            )
          }
        >
          <tab.icon className="size-3.5" />
          {tab.label}
        </NavLink>
      ))}
    </div>
  );
}

export function AdminBadge() {
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[9.5px] font-semibold uppercase tracking-wider text-amber-300">
      <Activity className="size-2.5" /> Administrator
    </span>
  );
}

export function AdminSection({ children }: { children: ReactNode }) {
  return <div className="space-y-5">{children}</div>;
}
