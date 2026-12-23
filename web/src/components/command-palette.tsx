"use client";

import { MessageSquare, SunMoon } from "lucide-react";
import { useTheme } from "next-themes";
import * as React from "react";
import { useAppNavigate } from "@/components/app-link";
import { useAppStore } from "@/components/app-store";
import {
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
  CommandShortcut,
} from "@/components/ui/command";
import { formatRelativeTime } from "@/lib/format";
import { NAV_ITEMS } from "@/lib/nav";

export function CommandPalette({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const navigate = useAppNavigate();
  const { sessions } = useAppStore();
  const { resolvedTheme, setTheme } = useTheme();

  const go = React.useCallback(
    (href: string) => {
      onOpenChange(false);
      navigate(href);
    },
    [navigate, onOpenChange],
  );

  const recent = React.useMemo(() => sessions.slice(0, 8), [sessions]);

  return (
    <CommandDialog
      open={open}
      onOpenChange={onOpenChange}
      title="命令面板"
      description="搜索页面、会话，或执行快捷操作"
      showCloseButton={false}
      className="sm:max-w-lg"
    >
      <CommandInput placeholder="搜索页面、会话或操作…" />
      <CommandList className="max-h-[min(60vh,380px)]">
        <CommandEmpty>没有找到结果</CommandEmpty>
        <CommandGroup heading="快捷操作">
          <CommandItem value="新建对话 new chat" keywords={["new", "chat", "创建"]} onSelect={() => go("/chat")}>
            <MessageSquare />
            新建对话
            <CommandShortcut>对话</CommandShortcut>
          </CommandItem>
          <CommandItem
            value="切换主题 theme dark light"
            keywords={["theme", "dark", "light", "外观"]}
            onSelect={() => {
              setTheme(resolvedTheme === "dark" ? "light" : "dark");
              onOpenChange(false);
            }}
          >
            <SunMoon />
            切换主题（浅色 / 深色）
          </CommandItem>
        </CommandGroup>
        <CommandSeparator />
        <CommandGroup heading="页面">
          {NAV_ITEMS.map((item) => (
            <CommandItem
              key={item.href}
              value={`${item.title} ${item.href}`}
              keywords={[item.description, item.href]}
              onSelect={() => go(item.href)}
            >
              <item.icon />
              <span>{item.title}</span>
              <span className="ml-auto truncate text-xs text-muted-foreground">{item.description}</span>
            </CommandItem>
          ))}
        </CommandGroup>
        {recent.length > 0 ? (
          <>
            <CommandSeparator />
            <CommandGroup heading="最近会话">
              {recent.map((session) => (
                <CommandItem
                  key={session.id}
                  value={`${session.title} ${session.id}`}
                  keywords={["session", "会话", "对话"]}
                  onSelect={() => go(`/chat?session=${encodeURIComponent(session.id)}`)}
                >
                  <MessageSquare />
                  <span className="min-w-0 flex-1 truncate">{session.title}</span>
                  <span className="shrink-0 text-xs text-muted-foreground">
                    {formatRelativeTime(session.updated_at)}
                  </span>
                </CommandItem>
              ))}
            </CommandGroup>
          </>
        ) : null}
      </CommandList>
    </CommandDialog>
  );
}
