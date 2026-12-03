import { cn } from "@/lib/utils";

export function LogoMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 64 64" fill="none" className={cn("size-8", className)} aria-hidden>
      <defs>
        <linearGradient id="sd-shield" x1="10" y1="6" x2="54" y2="58" gradientUnits="userSpaceOnUse">
          <stop stopColor="#00E599" />
          <stop offset="1" stopColor="#00C8A0" stopOpacity="0.45" />
        </linearGradient>
      </defs>
      <path
        d="M32 5.5l20.5 8.2v16.6c0 13.2-8.4 23.6-20.5 29.2C20 53.9 11.5 43.5 11.5 30.3V13.7L32 5.5z"
        stroke="url(#sd-shield)"
        strokeWidth="3.4"
        strokeLinejoin="round"
      />
      <path d="M22 25.5l8 7-8 7" stroke="#F1F5F9" strokeWidth="3.6" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M34.5 40h8" stroke="#00E599" strokeWidth="3.6" strokeLinecap="round" />
    </svg>
  );
}

export function Logo({ compact = false, className }: { compact?: boolean; className?: string }) {
  return (
    <div className={cn("flex items-center gap-2.5", className)}>
      <LogoMark className="size-8 shrink-0" />
      {compact ? null : (
        <div className="leading-none">
          <span className="text-[15px] font-semibold tracking-tight text-foreground">
            Sudo<span className="text-primary">Desk</span>
          </span>
          <span className="mt-0.5 block text-[9.5px] font-medium uppercase tracking-[0.16em] text-muted-foreground/70">
            Security workspace
          </span>
        </div>
      )}
    </div>
  );
}
