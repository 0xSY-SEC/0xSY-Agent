"use client";

import { KeyRound, Loader2, ShieldAlert } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  closeTokenLoginDialog,
  getWebAuthState,
  installWebAuthInterceptor,
  loginWithToken,
  openTokenLoginDialog,
  subscribeWebAuth,
} from "@/lib/web-auth";

/**
 * Global Web access-token gate (BUG-58): installs the `/api/` 401 fetch interceptor once and
 * renders the shared token input dialog whenever any API request hits 401.
 */
export function WebTokenGate() {
  const authState = React.useSyncExternalStore(subscribeWebAuth, getWebAuthState, () => ({
    open: false,
    message: "",
    tokenRequired: false,
  }));
  const [token, setToken] = React.useState("");
  const [submitting, setSubmitting] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const inputRef = React.useRef<HTMLInputElement>(null);

  React.useEffect(() => installWebAuthInterceptor(), []);

  React.useEffect(() => {
    if (authState.open) {
      setError(null);
      setSubmitting(false);
      const timer = window.setTimeout(() => inputRef.current?.focus(), 50);
      return () => window.clearTimeout(timer);
    }
    setToken("");
  }, [authState.open]);

  const handleOpenChange = (open: boolean) => {
    if (!open && !submitting) closeTokenLoginDialog();
  };

  const handleSubmit = async (event?: React.FormEvent) => {
    event?.preventDefault();
    if (submitting) return;
    const value = token.trim();
    if (!value) {
      setError("请输入访问令牌");
      inputRef.current?.focus();
      return;
    }
    setSubmitting(true);
    setError(null);
    const result = await loginWithToken(value);
    setSubmitting(false);
    if (!result.ok) {
      setError(result.message);
      return;
    }
    setToken("");
    toast.success("已通过 Web 访问令牌验证");
  };

  return (
    <>
      {authState.tokenRequired && !authState.open ? (
        <div className="fixed right-4 bottom-4 z-40">
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => openTokenLoginDialog("输入 Web 访问令牌以恢复后端连接")}
            className="glass-strong gap-2 shadow-lg"
            data-testid="web-token-reopen-btn"
          >
            <KeyRound className="size-icon" aria-hidden="true" />
            输入访问令牌
          </Button>
        </div>
      ) : null}

      <Dialog open={authState.open} onOpenChange={handleOpenChange}>
        <DialogContent
          className="sm:max-w-md"
          data-testid="web-token-dialog"
          onEscapeKeyDown={(e) => {
            if (submitting) e.preventDefault();
          }}
        >
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <ShieldAlert className="size-icon text-amber-500" aria-hidden="true" />
              需要 Web 访问令牌
            </DialogTitle>
            <DialogDescription>
              {authState.message || "后端启用了访问令牌保护（401），验证通过后自动继续之前的请求。"}
            </DialogDescription>
          </DialogHeader>

          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-3">
            <div className="space-y-2">
              <Label htmlFor="web-token-input">访问令牌</Label>
              <Input
                ref={inputRef}
                id="web-token-input"
                type="password"
                value={token}
                onChange={(e) => {
                  setToken(e.target.value);
                  if (error) setError(null);
                }}
                placeholder="粘贴 web-token 或 OXSY_WEB_TOKEN 的值"
                autoComplete="off"
                disabled={submitting}
                aria-invalid={Boolean(error)}
                aria-describedby="web-token-hint"
                data-testid="web-token-input"
              />
              {error ? (
                <p role="alert" className="text-xs text-destructive" data-testid="web-token-error">
                  {error}
                </p>
              ) : null}
            </div>

            <div
              id="web-token-hint"
              className="space-y-2 rounded-md bg-muted/50 px-3 py-3 text-[11px] leading-relaxed text-muted-foreground"
            >
              <p>
                令牌查看位置：服务端 <code className="font-mono text-foreground">OXSY_HOME</code> 目录下的{" "}
                <code className="font-mono text-foreground">web-token</code> 文件（默认{" "}
                <code className="font-mono text-foreground">~/.0xsy/web-token</code>，Windows 为{" "}
                <code className="font-mono text-foreground">%USERPROFILE%\.0xsy\web-token</code>）。
              </p>
              <p>
                也可使用环境变量 <code className="font-mono">OXSY_WEB_TOKEN</code> 的值，或用{" "}
                <code className="font-mono">/?token=&lt;令牌&gt;</code> 打开页面完成登录。
              </p>
            </div>

            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => closeTokenLoginDialog()} disabled={submitting}>
                稍后
              </Button>
              <Button type="submit" disabled={submitting || !token.trim()} data-testid="web-token-submit">
                {submitting ? <Loader2 className="animate-spin" aria-hidden="true" /> : <KeyRound aria-hidden="true" />}
                验证并继续
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  );
}
