"use client";

import { ArrowUp, CircleAlert, FileText, Loader2, Paperclip, Square, X, Zap } from "lucide-react";
import * as React from "react";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { formatFileSize, normalizePastedFile, type PendingAttachment } from "@/lib/attachments";
import { cn } from "@/lib/utils";
import { ContextMeter } from "./context-meter";
import { ModelControls } from "./model-selector";
import { PermissionModeControls } from "./permission-selector";
import { RiskGateControls } from "./risk-gate-selector";

const MAX_ROWS = 8;

export interface ChatComposerProps {
  value: string;
  onChange: (value: string) => void;
  /** Enter / send button. While running this sends a queued message (`mode:"queue"`). */
  onSend: () => void;
  /** "立即打断并发送" — cancels the current run and starts a new one with this message. */
  onInterrupt: () => void;
  running: boolean;
  stopping: boolean;
  /** True while a POST /messages request is in flight (only send actions are disabled). */
  posting?: boolean;
  onStop: () => void;
  usageText?: string;
  disabled?: boolean;
  focusNonce: number;
  /** Context usage meter props (rendered on the right of the model selector row). */
  contextTokens?: number | null;
  compactThreshold?: number;
  contextWindow?: number | null;
  /** Pending local attachments (uploaded on send). */
  attachments?: PendingAttachment[];
  onAddFiles?: (files: File[]) => void;
  onRemoveAttachment?: (localId: string) => void;
}

export const ChatComposer = React.memo(function ChatComposer({
  value,
  onChange,
  onSend,
  onInterrupt,
  running,
  stopping,
  posting = false,
  onStop,
  usageText,
  disabled = false,
  focusNonce,
  contextTokens,
  compactThreshold,
  contextWindow,
  attachments = [],
  onAddFiles,
  onRemoveAttachment,
}: ChatComposerProps) {
  const textareaRef = React.useRef<HTMLTextAreaElement>(null);
  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const wasRunningRef = React.useRef(running);
  const nonceRef = React.useRef(focusNonce);

  // Auto-grow from 1 row up to MAX_ROWS; switch to internal scrolling beyond that.
  const resize = React.useCallback(() => {
    const el = textareaRef.current;
    if (!el) return;
    const style = window.getComputedStyle(el);
    const lineHeight = Number.parseFloat(style.lineHeight) || 24;
    const paddingY = (Number.parseFloat(style.paddingTop) || 0) + (Number.parseFloat(style.paddingBottom) || 0);
    const borderY = (Number.parseFloat(style.borderTopWidth) || 0) + (Number.parseFloat(style.borderBottomWidth) || 0);
    const minHeight = lineHeight + paddingY + borderY;
    const maxHeight = lineHeight * MAX_ROWS + paddingY + borderY;
    el.style.height = "auto";
    const contentHeight = el.scrollHeight + borderY;
    el.style.height = `${Math.min(Math.max(contentHeight, minHeight), maxHeight)}px`;
    el.style.overflowY = contentHeight > maxHeight ? "auto" : "hidden";
  }, []);

  // biome-ignore lint/correctness/useExhaustiveDependencies: value and attachments trigger re-measuring the textarea
  React.useLayoutEffect(() => {
    resize();
  }, [value, attachments.length, resize]);

  // Focus after an explicit request (new chat) or after a finished run on desktop.
  React.useEffect(() => {
    const justStopped = wasRunningRef.current && !running;
    wasRunningRef.current = running;
    const nonceChanged = nonceRef.current !== focusNonce;
    nonceRef.current = focusNonce;
    if (disabled || running) return;
    const isDesktop = typeof window !== "undefined" && window.matchMedia("(min-width: 768px)").matches;
    if (nonceChanged) {
      textareaRef.current?.focus();
      return;
    }
    if (justStopped && isDesktop) {
      // Never steal focus from an open popover/sheet/menu or from another control the user focused
      // (e.g. the subagent popover opened just as the run finished must stay open).
      const active = document.activeElement;
      const overlayOpen = Boolean(
        document.querySelector(
          '[data-slot="popover-content"], [data-slot="sheet-content"], [data-slot="dropdown-menu-content"], [data-slot="select-content"]',
        ),
      );
      const form = textareaRef.current?.closest("form");
      const focusedOutsideComposer =
        active instanceof HTMLElement && active !== document.body && !form?.contains(active);
      if (!overlayOpen && !focusedOutsideComposer) textareaRef.current?.focus();
    }
  }, [running, disabled, focusNonce]);

  // Only loading/error disables the whole composer; while running the textarea stays editable.
  const isDisabled = disabled;
  const hasText = value.trim().length > 0;
  const hasAttachments = attachments.length > 0;
  const canSend = !isDisabled && !posting && (hasText || hasAttachments);

  const submit = () => {
    if (!canSend) return;
    onSend();
    textareaRef.current?.focus();
  };

  const interrupt = () => {
    if (!canSend) return;
    onInterrupt();
    textareaRef.current?.focus();
  };

  const handleKeyDown = (event: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (event.key !== "Enter" || event.shiftKey) return;
    // Don't send while an IME composition (e.g. Chinese input) is confirming.
    if (event.nativeEvent.isComposing || event.keyCode === 229) return;
    event.preventDefault();
    submit();
  };

  const handlePaste = (event: React.ClipboardEvent<HTMLTextAreaElement>) => {
    if (!onAddFiles || isDisabled) return;
    const items = event.clipboardData?.items;
    if (!items || items.length === 0) return;
    const files: File[] = [];
    for (let i = 0; i < items.length; i += 1) {
      const item = items[i];
      if (item && item.kind === "file") {
        const file = item.getAsFile();
        if (file) files.push(normalizePastedFile(file));
      }
    }
    if (files.length === 0) return;
    onAddFiles(files);
    // Only swallow the default paste when the clipboard carries files without text —
    // when both are present keep native text insertion and also attach the files.
    const plainText = event.clipboardData.getData("text/plain");
    if (!plainText) event.preventDefault();
  };

  return (
    <div className={cn("oxsy-composer-glow rounded-xl", running && "is-streaming")}>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          submit();
        }}
        className="rounded-xl bg-card transition-colors duration-150"
      >
        <input
          ref={fileInputRef}
          type="file"
          multiple
          className="hidden"
          data-testid="attachment-file-input"
          aria-hidden="true"
          tabIndex={-1}
          onChange={(event) => {
            const files = Array.from(event.target.files ?? []);
            if (files.length > 0 && onAddFiles) onAddFiles(files);
            event.target.value = "";
          }}
        />

        {hasAttachments ? (
          <div className="flex flex-wrap gap-2 px-3 pt-3" data-testid="pending-attachments">
            {attachments.map((att) => {
              const isError = att.status === "error";
              const isUploading = att.status === "uploading";
              return (
                <div
                  key={att.localId}
                  data-testid="pending-attachment"
                  data-local-id={att.localId}
                  data-status={att.status}
                  data-filename={att.file.name}
                  title={isError ? att.error || "上传失败" : att.file.name}
                  className={cn(
                    "group/att relative flex max-w-53 items-center gap-2 rounded-md border bg-muted/30 p-2 pr-8 text-xs transition-colors",
                    isError && "border-destructive/60 bg-destructive/5",
                  )}
                >
                  {att.previewUrl ? (
                    /* biome-ignore lint/performance/noImgElement: local object URL preview */
                    <img
                      src={att.previewUrl}
                      alt={att.file.name}
                      className="size-control-lg shrink-0 rounded-sm border bg-background object-cover"
                    />
                  ) : (
                    <div className="flex size-control-lg shrink-0 items-center justify-center rounded-sm border bg-background text-muted-foreground">
                      <FileText className="size-icon-md" aria-hidden="true" />
                    </div>
                  )}
                  <div className="flex min-w-0 flex-col gap-1">
                    <span className="max-w-28 truncate text-2xs font-medium leading-tight">{att.file.name}</span>
                    <span className="flex items-center gap-1 text-2xs leading-tight text-muted-foreground">
                      {isUploading ? (
                        <>
                          <Loader2 className="size-icon shrink-0 animate-spin" aria-hidden="true" />
                          <span>上传中…</span>
                        </>
                      ) : isError ? (
                        <>
                          <CircleAlert className="size-icon shrink-0 text-destructive" aria-hidden="true" />
                          <span className="text-destructive">上传失败</span>
                        </>
                      ) : (
                        formatFileSize(att.file.size)
                      )}
                    </span>
                  </div>
                  {isUploading ? (
                    <Loader2
                      className="absolute top-1 right-8 size-icon animate-spin text-primary"
                      aria-label="上传中"
                    />
                  ) : null}
                  <button
                    type="button"
                    onClick={() => onRemoveAttachment?.(att.localId)}
                    aria-label={`移除附件 ${att.file.name}`}
                    title="移除附件"
                    data-testid="remove-attachment"
                    className="absolute top-1 right-1 flex size-control-xs items-center justify-center rounded-full bg-background/80 text-muted-foreground transition-colors after:absolute after:-inset-2 after:content-[''] hover:bg-accent hover:text-foreground"
                  >
                    <X className="size-icon" />
                  </button>
                </div>
              );
            })}
          </div>
        ) : null}

        <div className="px-3 pt-3 pb-1">
          <Textarea
            ref={textareaRef}
            rows={1}
            value={value}
            onChange={(event) => onChange(event.target.value)}
            onKeyDown={handleKeyDown}
            onPaste={handlePaste}
            disabled={isDisabled}
            placeholder={running ? "运行中：输入消息将排队发送，可立即打断…" : "给 0xSY Agent 发送消息…"}
            aria-label="消息输入框"
            className="max-h-50 min-h-control-xs resize-none [field-sizing:fixed] border-0 bg-transparent px-0 py-0 text-sm leading-6 shadow-none focus-visible:border-transparent focus-visible:ring-0 disabled:opacity-60 dark:bg-transparent"
          />
        </div>

        <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5 border-t border-border/50 px-2.5 py-2 sm:flex-nowrap sm:gap-2 sm:px-3">
          <Tooltip>
            <TooltipTrigger asChild>
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                disabled={isDisabled || !onAddFiles}
                onClick={() => fileInputRef.current?.click()}
                title="添加图片或文件（支持粘贴/拖拽）"
                aria-label="添加图片或文件（支持粘贴/拖拽）"
                data-testid="attach-file-button"
                className="order-1 shrink-0 rounded-full text-muted-foreground hover:text-foreground sm:order-none"
              >
                <Paperclip />
              </Button>
            </TooltipTrigger>
            <TooltipContent side="top">添加图片或文件（支持粘贴/拖拽，单个 ≤ 20MB）</TooltipContent>
          </Tooltip>
          <span aria-hidden="true" className="mx-1 hidden h-4 w-px shrink-0 bg-border/70 sm:block" />
          <div className="order-2 flex min-w-0 flex-1 items-center sm:order-none sm:flex-none">
            <ModelControls disabled={isDisabled} />
          </div>
          <div className="order-last flex basis-full shrink-0 items-center gap-0.5 sm:order-none sm:basis-auto">
            <PermissionModeControls />
            <RiskGateControls />
          </div>

          <div className="order-3 ml-auto flex shrink-0 items-center gap-1.5 sm:order-none sm:gap-2">
            {contextTokens != null ? (
              <div className="min-w-0 sm:hidden" data-testid="context-meter-slot-mobile">
                <ContextMeter
                  contextTokens={contextTokens}
                  compactThreshold={compactThreshold}
                  contextWindow={contextWindow}
                  compact
                />
              </div>
            ) : null}
            {contextTokens != null ? (
              <div className="hidden min-w-0 shrink-0 items-center sm:flex" data-testid="context-meter-slot">
                <ContextMeter
                  contextTokens={contextTokens}
                  compactThreshold={compactThreshold}
                  contextWindow={contextWindow}
                />
              </div>
            ) : null}
            {usageText ? (
              <span className="hidden text-2xs whitespace-nowrap text-muted-foreground/75 tabular-nums 2xl:inline">
                {usageText}
              </span>
            ) : null}
            {running ? (
              <>
                {hasText || hasAttachments ? (
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-sm"
                        onClick={interrupt}
                        disabled={!canSend}
                        aria-label="立即打断并发送"
                        title="立即打断并发送"
                        data-testid="interrupt-send"
                        className="rounded-full text-amber-600 transition-transform duration-150 hover:bg-amber-500/10 hover:text-amber-700 active:scale-90 dark:text-amber-400 dark:hover:text-amber-300"
                      >
                        <Zap className="size-icon" />
                      </Button>
                    </TooltipTrigger>
                    <TooltipContent side="top">立即打断并发送：停止当前回复，用这条消息开始新一轮</TooltipContent>
                  </Tooltip>
                ) : null}
                <Button
                  type="submit"
                  size="icon-sm"
                  disabled={!canSend}
                  aria-label="排队发送"
                  title="排队发送（Enter）"
                  data-testid="queue-send"
                  className="rounded-full transition-transform duration-150 active:scale-90 disabled:bg-muted disabled:text-muted-foreground/50 disabled:opacity-100"
                >
                  <ArrowUp />
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  onClick={onStop}
                  aria-busy={stopping || undefined}
                  aria-label={stopping ? "正在停止生成" : "停止生成"}
                  title={stopping ? "正在停止生成…（若长时间未响应，可再次点击请求停止）" : "停止生成"}
                  data-testid="stop-generating"
                  className={cn(
                    "rounded-full bg-destructive/10 text-destructive transition-transform duration-150 hover:bg-destructive/20 hover:text-destructive active:scale-90",
                    stopping && "opacity-80",
                  )}
                >
                  {stopping ? (
                    <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                  ) : (
                    <Square className="size-icon fill-current" aria-hidden="true" />
                  )}
                </Button>
              </>
            ) : (
              <Button
                type="submit"
                size="icon-sm"
                disabled={!canSend}
                aria-label="发送消息"
                title="发送"
                data-testid="send-button"
                className="rounded-full transition-transform duration-150 active:scale-90 disabled:bg-muted disabled:text-muted-foreground/50 disabled:opacity-100"
              >
                <ArrowUp />
              </Button>
            )}
          </div>
        </div>
      </form>
    </div>
  );
});
