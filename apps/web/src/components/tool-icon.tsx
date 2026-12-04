import type { LucideIcon } from "lucide-react";
import {
  Binary,
  Bug,
  Crosshair,
  Database,
  FileSearch,
  FileText,
  Fingerprint,
  Globe,
  Globe2,
  Hash,
  KeyRound,
  Network,
  Radar,
  Radio,
  Route,
  ScanSearch,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Tags,
  Terminal,
  Wrench,
} from "lucide-react";

const ICONS: Record<string, LucideIcon> = {
  network: Network,
  globe: Globe,
  "globe-2": Globe2,
  "scan-search": ScanSearch,
  crosshair: Crosshair,
  fingerprint: Fingerprint,
  "key-round": KeyRound,
  binary: Binary,
  "file-search": FileSearch,
  "file-hash": Hash,
  route: Route,
  radio: Radio,
  "shield-check": ShieldCheck,
  "shield-alert": ShieldAlert,
  shield: Shield,
  tags: Tags,
  database: Database,
  server: Server,
  bug: Bug,
  terminal: Terminal,
  radar: Radar,
  "file-text": FileText,
  hash: Hash,
  wrench: Wrench,
};

export function ToolIcon({ name, className }: { name?: string | null; className?: string }) {
  const Icon = (name && ICONS[name]) || Wrench;
  return <Icon className={className} aria-hidden />;
}
