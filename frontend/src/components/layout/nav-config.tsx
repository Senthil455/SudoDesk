import type { LucideIcon } from "lucide-react";
import {
  Activity,
  Binary,
  BookOpen,
  Boxes,
  ClipboardList,
  Crosshair,
  FileSearch,
  FileText,
  Fingerprint,
  Globe,
  History,
  KeyRound,
  LayoutDashboard,
  LayoutGrid,
  LifeBuoy,
  Network,
  ScanSearch,
  Settings,
  ShieldCheck,
  Star,
  TerminalSquare,
} from "lucide-react";

export interface NavItem {
  label: string;
  href: string;
  icon: LucideIcon;
  adminOnly?: boolean;
}

export interface NavSection {
  label: string;
  items: NavItem[];
}

export const navSections: NavSection[] = [
  {
    label: "Main",
    items: [
      { label: "Overview", href: "/", icon: LayoutDashboard },
      { label: "My Workspace", href: "/workspace", icon: LayoutGrid },
      { label: "All Tools", href: "/tools", icon: Boxes },
      { label: "Favorites", href: "/favorites", icon: Star },
      { label: "Recent Activity", href: "/activity", icon: Activity },
    ],
  },
  {
    label: "Cybersecurity",
    items: [
      { label: "Network Security", href: "/category/network-security", icon: Network },
      { label: "Web Security", href: "/category/web-security", icon: Globe },
      { label: "Vulnerability Assessment", href: "/category/vulnerability-assessment", icon: ScanSearch },
      { label: "Penetration Testing", href: "/category/penetration-testing", icon: Crosshair },
      { label: "Digital Forensics", href: "/category/digital-forensics", icon: Fingerprint },
      { label: "Password Security", href: "/passwords", icon: KeyRound },
      { label: "Cryptography", href: "/cryptography", icon: Binary },
      { label: "File Analysis", href: "/category/file-analysis", icon: FileSearch },
    ],
  },
  {
    label: "Environment",
    items: [
      { label: "Terminal", href: "/terminal", icon: TerminalSquare },
      { label: "Running Jobs", href: "/jobs", icon: ClipboardList },
      { label: "Scan History", href: "/history", icon: History },
      { label: "Reports", href: "/reports", icon: FileText },
    ],
  },
  {
    label: "System",
    items: [
      { label: "Settings", href: "/settings", icon: Settings },
      { label: "Documentation", href: "/documentation", icon: BookOpen },
      { label: "Help & Support", href: "/help", icon: LifeBuoy },
    ],
  },
  {
    label: "Administration",
    items: [{ label: "Admin Console", href: "/admin", icon: ShieldCheck, adminOnly: true }],
  },
];

export const searchablePages: { label: string; href: string; keywords: string }[] = [
  { label: "Overview", href: "/", keywords: "dashboard home" },
  { label: "My Workspace", href: "/workspace", keywords: "personal favorites recent" },
  { label: "All Tools", href: "/tools", keywords: "toolbox registry" },
  { label: "Favorites", href: "/favorites", keywords: "starred" },
  { label: "Recent Activity", href: "/activity", keywords: "history log" },
  { label: "Terminal", href: "/terminal", keywords: "shell console linux" },
  { label: "Running Jobs", href: "/jobs", keywords: "queue tasks" },
  { label: "Scan History", href: "/history", keywords: "past results" },
  { label: "Reports", href: "/reports", keywords: "pdf csv json html export" },
  { label: "Cryptography", href: "/cryptography", keywords: "base64 hex hashing certificate openssl" },
  { label: "Password Security", href: "/passwords", keywords: "hash strength audit" },
  { label: "Settings", href: "/settings", keywords: "profile password sessions preferences" },
  { label: "Documentation", href: "/documentation", keywords: "guide manual" },
  { label: "Help & Support", href: "/help", keywords: "support faq" },
  { label: "Admin Console", href: "/admin", keywords: "users system audit configuration" },
  { label: "Network Security", href: "/category/network-security", keywords: "nmap dns whois traceroute" },
  { label: "Web Security", href: "/category/web-security", keywords: "http tls headers nikto whatweb" },
  { label: "Digital Forensics", href: "/category/digital-forensics", keywords: "exif binwalk autopsy volatility" },
  { label: "File Analysis", href: "/category/file-analysis", keywords: "upload hash inspect" },
];
