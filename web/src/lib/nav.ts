import {
  Bot,
  Crosshair,
  FolderKanban,
  FolderOpen,
  Gauge,
  LayoutDashboard,
  ListChecks,
  type LucideIcon,
  MessageSquare,
  Network,
  Plug,
  ScrollText,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wrench,
} from "lucide-react";

export interface NavItem {
  title: string;
  href: string;
  icon: LucideIcon;
  description: string;
}

export const NAV_ITEMS: NavItem[] = [
  { title: "概览", href: "/", icon: LayoutDashboard, description: "运行状态与近期会话" },
  { title: "指挥", href: "/commander", icon: Crosshair, description: "主控台：资产平台对接与渗透下发" },
  { title: "项目", href: "/projects", icon: FolderKanban, description: "项目容器、工作目录与数据归属" },
  { title: "对话", href: "/chat", icon: MessageSquare, description: "与 Agent 对话" },
  { title: "文件", href: "/files", icon: FolderOpen, description: "当前项目工作目录与文件预览" },
  { title: "Agents", href: "/agents", icon: Bot, description: "可调度的子 Agent" },
  { title: "技能", href: "/skills", icon: Sparkles, description: "可复用的技能包" },
  { title: "工具", href: "/tools", icon: Wrench, description: "Agent 可调用的工具" },
  { title: "流量", href: "/traffic", icon: Network, description: "HTTP 请求历史与抓包详情" },
  { title: "JS 规则", href: "/rules", icon: ShieldCheck, description: "JS 敏感信息规则（与 Recon 共享同一规则文件）" },
  {
    title: "漏洞库",
    href: "/vulns",
    icon: ShieldAlert,
    description: "AI 测试流量后写入的漏洞与测试结论",
  },
  { title: "MCP", href: "/mcp", icon: Plug, description: "MCP 服务器管理" },
  { title: "任务", href: "/tasks", icon: ListChecks, description: "后台任务" },
  { title: "用量", href: "/usage", icon: Gauge, description: "AI 用量监测" },
  { title: "日志", href: "/logs", icon: ScrollText, description: "渗透测试、模型调用与系统运行日志" },
  {
    title: "拦截记录",
    href: "/intercepts",
    icon: ShieldAlert,
    description: "危险操作拦截、审批与拒绝记录",
  },
  { title: "设置", href: "/settings", icon: Settings, description: "环境与偏好" },
];

/** Strip trailing slashes (except for the root path) so `/chat/` and `/chat` compare equal. */
export function normalizePathname(pathname: string | null | undefined): string {
  if (!pathname) return "/";
  const trimmed = pathname.replace(/\/+$/, "");
  return trimmed === "" ? "/" : trimmed;
}

export function isNavActive(pathname: string, href: string): boolean {
  const path = normalizePathname(pathname);
  if (href === "/") return path === "/";
  return path === href || path.startsWith(`${href}/`);
}

export function findNavItem(pathname: string): NavItem | undefined {
  const path = normalizePathname(pathname);
  return NAV_ITEMS.find((item) => isNavActive(path, item.href));
}

/** Last path segment of a cwd path, tolerating both `/` and `\` separators. */
export function cwdBasename(cwd?: string | null): string {
  if (!cwd) return "";
  const trimmed = cwd.trim().replace(/[\\/]+$/, "");
  if (!trimmed) return cwd.trim();
  const parts = trimmed.split(/[\\/]/);
  return parts[parts.length - 1] || trimmed;
}
