import {
  Bot,
  FilePenLine,
  FileText,
  FolderSearch,
  Globe,
  ListChecks,
  type LucideIcon,
  Search,
  Sparkles,
  Terminal,
  Wrench,
} from "lucide-react";

export interface ToolVisual {
  icon: LucideIcon;
  category: string;
}

/**
 * Icon + category label for a tool name. Shared by the tool call cards and the tools table.
 * bash → Terminal, read → FileText, write/edit → FilePenLine, glob → FolderSearch, grep → Search,
 * agent → Bot, skill → Sparkles, browser → Globe, task_* and send_message → ListChecks, everything else → Wrench.
 */
export function toolVisual(name: string): ToolVisual {
  const tool = (name || "").toLowerCase();
  if (tool === "bash") return { icon: Terminal, category: "Shell" };
  if (tool === "browser") return { icon: Globe, category: "浏览器" };
  if (tool === "read") return { icon: FileText, category: "文件" };
  if (tool === "write" || tool === "edit") return { icon: FilePenLine, category: "文件" };
  if (tool === "glob") return { icon: FolderSearch, category: "搜索" };
  if (tool === "grep") return { icon: Search, category: "搜索" };
  if (tool === "agent") return { icon: Bot, category: "Agent" };
  if (tool === "skill") return { icon: Sparkles, category: "技能" };
  if (tool === "send_message" || tool.startsWith("task_")) return { icon: ListChecks, category: "任务" };
  if (tool.startsWith("mcp__")) return { icon: Wrench, category: "MCP" };
  return { icon: Wrench, category: "工具" };
}
