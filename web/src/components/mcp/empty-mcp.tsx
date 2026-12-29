"use client";

import { Check, Copy, Plug, Plus, RefreshCw } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { copyText } from "@/lib/utils";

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

function ExampleCard({ title, hint, code, testId }: { title: string; hint: string; code: string; testId: string }) {
  const [copied, setCopied] = React.useState(false);
  const timerRef = React.useRef<number | null>(null);
  React.useEffect(
    () => () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    },
    [],
  );

  const handleCopy = async () => {
    const ok = await copyText(code);
    if (!ok) {
      toast.error("复制失败", { description: "无法访问剪贴板" });
      return;
    }
    setCopied(true);
    if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    timerRef.current = window.setTimeout(() => setCopied(false), 1600);
    toast.success("已复制示例配置", { description: "粘贴到 settings.json 的 mcp_servers 中即可" });
  };

  return (
    <div className="overflow-hidden rounded-lg border bg-card/70 shadow-xs">
      <div className="flex items-center justify-between gap-2 border-b bg-muted/40 px-3 py-2 text-xs font-medium">
        <span className="min-w-0 truncate">{title}</span>
        <div className="flex shrink-0 items-center gap-2">
          <span className="hidden font-mono text-[10px] font-normal text-muted-foreground sm:inline">{hint}</span>
          <Button
            type="button"
            variant="outline"
            size="xs"
            className="h-control-sm gap-1 px-2 text-[11px]"
            onClick={() => void handleCopy()}
            aria-label={`复制${title}示例`}
            data-testid={testId}
          >
            {copied ? <Check className="size-icon text-emerald-600" /> : <Copy className="size-icon" />}
            复制
          </Button>
        </div>
      </div>
      <pre className="scrollbar-thin overflow-x-auto p-3 font-mono text-[11px] leading-relaxed whitespace-pre">
        {code}
      </pre>
    </div>
  );
}

export function McpEmptyState({
  onRefresh,
  refreshing,
  onCreate,
}: {
  onRefresh: () => void;
  refreshing: boolean;
  onCreate?: () => void;
}) {
  return (
    <Card className="border-dashed bg-muted/20 py-0">
      <Empty className="p-6 md:p-10">
        <EmptyHeader className="max-w-md">
          <EmptyMedia variant="icon">
            <Plug />
          </EmptyMedia>
          <EmptyTitle>尚未配置 MCP 服务器</EmptyTitle>
          <EmptyDescription>
            点击「新增 MCP 服务器」即可添加 stdio 或 Streamable HTTP 服务，保存后立即连接并写入{" "}
            <code className="font-mono">settings.json</code>（无需重启）。也可手动编辑{" "}
            <code className="font-mono">~/.0xsy/settings.json</code> 或项目{" "}
            <code className="font-mono">.0xsy/settings.json</code> 的 <code className="font-mono">mcp_servers</code>{" "}
            后重启服务加载。
          </EmptyDescription>
        </EmptyHeader>

        <EmptyContent className="w-full max-w-4xl items-stretch">
          <div className="grid grid-cols-1 gap-3 text-left md:grid-cols-2">
            <ExampleCard
              title="stdio（本地命令）"
              hint="command / args"
              code={STDIO_EXAMPLE}
              testId="mcp-empty-copy-stdio"
            />
            <ExampleCard
              title="Streamable HTTP（远程服务）"
              hint="url / headers"
              code={HTTP_EXAMPLE}
              testId="mcp-empty-copy-http"
            />
          </div>

          <p className="text-center text-xs text-muted-foreground">
            HTTP Token 建议用{" "}
            <code className="rounded-xs bg-muted px-1 py-1 font-mono text-[11px]">{`\${ENV_NAME}`}</code>{" "}
            环境变量引用，避免把真实密钥明文写入配置文件。
          </p>

          <div className="flex flex-wrap justify-center gap-2 pt-1">
            {onCreate ? (
              <Button type="button" size="sm" onClick={onCreate} data-testid="mcp-empty-create">
                <Plus />
                新增 MCP 服务器
              </Button>
            ) : null}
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
