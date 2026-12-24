import { Badge } from "@/components/ui/badge";
import { projectColorHex } from "@/lib/projects";
import { cn } from "@/lib/utils";

export interface ProjectBadgeProject {
  name: string;
  color?: string | null;
}

/** Compact project chip: color dot + name, used in header, chat bar, and cross-project search results. */
export function ProjectBadge({
  project,
  className,
  title,
}: {
  project: ProjectBadgeProject | null | undefined;
  className?: string;
  title?: string;
}) {
  if (!project) return null;
  return (
    <Badge
      variant="outline"
      className={cn("max-w-48 gap-1.5 border-border/80 bg-background/60 px-2 font-normal", className)}
      title={title ?? project.name}
    >
      <span
        className="size-2 shrink-0 rounded-full"
        style={{ backgroundColor: projectColorHex(project.color) }}
        aria-hidden="true"
      />
      <span className="min-w-0 truncate">{project.name}</span>
    </Badge>
  );
}
