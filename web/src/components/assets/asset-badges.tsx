import type { LucideIcon } from "lucide-react";
import { Building2, Cable, FileText, Globe, Layers, Network, Route, Server, ShieldCheck, User } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { type AssetKind, assetKindLabel, assetSourceLabel } from "@/lib/assets";
import { cn } from "@/lib/utils";

const TYPE_ICONS: Record<AssetKind, LucideIcon> = {
  domain: Globe,
  subdomain: Network,
  ip: Server,
  port_service: Cable,
  certificate: ShieldCheck,
  company: Building2,
  person: User,
  endpoint: Route,
  virtual_host: Layers,
  due_diligence_report: FileText,
};

const TYPE_BADGE_CLASSES: Record<AssetKind, string> = {
  domain: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300",
  subdomain: "border-teal-500/30 bg-teal-500/10 text-teal-700 dark:text-teal-300",
  ip: "border-blue-500/30 bg-blue-500/10 text-blue-700 dark:text-blue-300",
  port_service: "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  certificate: "border-violet-500/30 bg-violet-500/10 text-violet-700 dark:text-violet-300",
  company: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  person: "border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300",
  endpoint: "border-orange-500/30 bg-orange-500/10 text-orange-700 dark:text-orange-300",
  virtual_host: "border-cyan-500/30 bg-cyan-500/10 text-cyan-700 dark:text-cyan-300",
  due_diligence_report: "border-indigo-500/30 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300",
};

export function AssetTypeIcon({ kind, className }: { kind: AssetKind; className?: string }) {
  const Icon = TYPE_ICONS[kind] ?? Layers;
  return <Icon className={cn("size-icon shrink-0", className)} aria-hidden="true" />;
}

export function AssetTypeBadge({ kind, className }: { kind: AssetKind; className?: string }) {
  return (
    <Badge variant="outline" className={cn("font-normal", TYPE_BADGE_CLASSES[kind], className)}>
      <AssetTypeIcon kind={kind} />
      {assetKindLabel(kind)}
    </Badge>
  );
}

export function AssetSourceChannelBadge({ source, className }: { source: string; className?: string }) {
  return (
    <Badge variant="secondary" className={cn("max-w-full font-normal", className)}>
      <span className="truncate">{assetSourceLabel(source)}</span>
    </Badge>
  );
}
