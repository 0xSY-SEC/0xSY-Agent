"use client";

import { Plug, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";

const STDIO_EXAMPLE = `{
  "mcp_servers": {
    "my-server": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "."] }
  }
}`;

const HTTP_EXAMPLE = `{
  "mcp_servers": {
    "remote": { "url": "https://example.com/mcp", "headers": { "Authorization": "Bearer \${MCP_TOKEN}" } }
  }
}`;

export function McpEmptyState({ onRefresh, refreshing }: { onRefresh: () => void; refreshing: boolean }) {
  return (
    <Card className="border-dashed bg-muted/20 py-0">
      <Empty className="p-6 md:p-10">
        <EmptyHeader className="max-w-md">
          <EmptyMedia variant="icon">
            <Plug />
          </EmptyMedia>
          <EmptyTitle>尚未配置 MCP 服务器</EmptyTitle>
          <EmptyDescription>
            在 ~/.0xsy/settings.json 或项目 .0xsy/settings.json 的 mcp_servers 中添加服务器配置，保存后重新检查即可。
          </EmptyDescription>
        </EmptyHeader>

        <EmptyContent className="w-full max-w-4xl items-stretch">
          <div className="grid grid-cols-1 gap-3 text-left md:grid-cols-2">
            <div className="overflow-hidden rounded-xl border bg-card shadow-xs">
              <div className="flex items-center justify-between border-b bg-muted/40 px-3 py-2 text-xs font-medium">
                <span>stdio（本地命令）</span>
                <span className="font-mono text-[10px] font-normal text-muted-foreground">command / args</span>
              </div>
              <pre className="overflow-x-auto p-3 font-mono text-[11px] leading-relaxed break-all whitespace-pre-wrap">
                {STDIO_EXAMPLE}
              </pre>
            </div>

            <div className="overflow-hidden rounded-xl border bg-card shadow-xs">
              <div className="flex items-center justify-between border-b bg-muted/40 px-3 py-2 text-xs font-medium">
                <span>Streamable HTTP（远程服务）</span>
                <span className="font-mono text-[10px] font-normal text-muted-foreground">url / headers</span>
              </div>
              <pre className="overflow-x-auto p-3 font-mono text-[11px] leading-relaxed break-all whitespace-pre-wrap">
                {HTTP_EXAMPLE}
              </pre>
            </div>
          </div>

          <p className="text-center text-xs text-muted-foreground">
            HTTP Token 建议用{" "}
            <code className="rounded bg-muted px-1 py-0.5 font-mono text-[11px]">{`\${ENV_NAME}`}</code>{" "}
            环境变量引用，避免把真实密钥明文写入配置文件。
          </p>

          <div className="flex justify-center pt-1">
            <Button type="button" variant="outline" size="sm" onClick={onRefresh} disabled={refreshing}>
              <RefreshCw className={refreshing ? "animate-spin" : undefined} />
              重新检查
            </Button>
          </div>
        </EmptyContent>
      </Empty>
    </Card>
  );
}
