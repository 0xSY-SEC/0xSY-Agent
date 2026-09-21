import { useCallback, useEffect, useRef, useState } from "react";
import { CopyIcon, SendIcon, SquareSplitHorizontalIcon, SquareSplitVerticalIcon } from "lucide-react";
import type { BrowserTrafficEntry } from "@zcode/shared";
import { cn } from "@/components/lib/utils.js";
import { Button } from "@/components/ui/button.js";
import { useOptionalPlatform } from "@/hooks/usePlatform.js";
import { useZCodeIntl } from "@/i18n/IntlProvider.js";
import { logger } from "@/logger.js";
import { useTrafficStore } from "@/browser-use/useTrafficStore.js";
import {
  TrafficBodyPreview,
  RawMessageView,
  buildCurlCommand,
  buildRawMessageText,
  isSensitiveHeader,
  redactHeaderValue,
  statusClassName,
} from "@/browser-use/browserTrafficPreview.js";
import { dispatchBrowserTrafficAddToChat } from "@/browser-use/browserTrafficToChat.js";

/**
 * 流量条目详情区：视图/布局切换、body 按需拉取、发给 AI / 复制 curl。
 * 从 BrowserTrafficPanel 拆出以满足单文件行数上限；数据仍全部走 useTrafficStore。
 */

function HeaderTable({
  headers,
  redact,
}: {
  headers: Record<string, string> | undefined;
  redact: boolean;
}) {
  const rawEntries = Object.entries(headers ?? {});
  if (rawEntries.length === 0) {
    return <div className="px-3 py-2 text-ui-sm text-foreground-subtlest">—</div>;
  }
  // 伪头（:method/:authority 等 HTTP/2 真实信息）置顶，普通头保持原序。
  const entries = [
    ...rawEntries.filter(([name]) => name.startsWith(":")),
    ...rawEntries.filter(([name]) => !name.startsWith(":")),
  ];
  return (
    <div className="grid grid-cols-[minmax(96px,auto)_1fr] gap-x-2 gap-y-0.5 px-3 py-2">
      {entries.map(([name, value]) => (
        <div key={name} className="col-span-2 grid grid-cols-subgrid">
          <div className="truncate font-mono text-ui-xs text-foreground-subtlest">{name}</div>
          <div
            className="min-w-0 break-all font-mono text-ui-xs text-foreground"
            title={redact && isSensitiveHeader(name) ? value : undefined}
          >
            {redact && isSensitiveHeader(name) ? redactHeaderValue(value) : value}
          </div>
        </div>
      ))}
    </div>
  );
}

export function BrowserTrafficDetail({ entry }: { entry: BrowserTrafficEntry }) {
  const { intl } = useZCodeIntl();
  const platform = useOptionalPlatform();
  const body = useTrafficStore((state) => state.bodies[entry.id]);
  const setBody = useTrafficStore((state) => state.setBody);
  const redact = useTrafficStore((state) => state.redactSensitive);
  const detailLayout = useTrafficStore((state) => state.detailLayout);
  const setDetailLayout = useTrafficStore((state) => state.setDetailLayout);
  const bodyRequestedRef = useRef(false);
  const [curlCopied, setCurlCopied] = useState(false);
  const [detailMode, setDetailMode] = useState<"raw" | "formatted">("raw");

  useEffect(() => {
    bodyRequestedRef.current = false;
  }, [entry.id]);

  useEffect(() => {
    // 未 finished 的请求 CDP 侧还没有响应体，此时拉 getResponseBody 必失败；
    // 等 finished 之后再拉，失败（缓冲逐出）也只报一次不再重试。
    if (!entry.finished || entry.isWebSocket) return;
    if (body !== undefined || bodyRequestedRef.current) return;
    if (!platform?.browserViewTrafficGetBody) return;
    bodyRequestedRef.current = true;
    void platform
      .browserViewTrafficGetBody(entry.id)
      .then((payload) => setBody(entry.id, payload))
      .catch((error: unknown) => {
        logger.debug("[browser-traffic] get body failed", {
          error: error instanceof Error ? error.message : String(error),
          id: entry.id,
        });
      });
  }, [body, entry.finished, entry.id, entry.isWebSocket, platform, setBody]);

  const handleCopyCurl = useCallback(() => {
    const command = buildCurlCommand(entry, body?.requestBody);
    void navigator.clipboard
      .writeText(command)
      .then(() => {
        setCurlCopied(true);
        window.setTimeout(() => setCurlCopied(false), 1500);
      })
      .catch((error: unknown) => {
        logger.debug("[browser-traffic] copy curl failed", {
          error: error instanceof Error ? error.message : String(error),
        });
      });
  }, [body?.requestBody, entry]);

  const handleSendToChat = useCallback(() => {
    // 追加到当前输入框（CustomEvent → composer），预填不发送；脱敏状态同步参与文本构造，
    // 默认打码的 Cookie 发给模型前用户可先切换明文。
    const text = buildRawMessageText({
      entry,
      requestBody: body?.requestBody,
      responseBody: body?.responseBody,
      responseBase64Encoded: body?.responseBase64Encoded,
      responseContentType: body?.contentType,
      redact,
    });
    dispatchBrowserTrafficAddToChat(text);
  }, [body, entry, redact]);

  const requestBody = body?.requestBody ?? entry.requestBodyPreview;
  const requestContentType =
    entry.requestHeaders?.["content-type"] ?? entry.requestHeaders?.["Content-Type"];

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-2 overflow-hidden">
      <div className="flex shrink-0 items-center justify-between gap-2 px-1">
        <div className="flex items-center gap-1">
          {(["raw", "formatted"] as const).map((candidate) => (
            <button
              key={candidate}
              type="button"
              onClick={() => setDetailMode(candidate)}
              className={
                detailMode === candidate
                  ? "rounded-md bg-selected px-2 py-0.5 text-ui-xs text-foreground"
                  : "rounded-md px-2 py-0.5 text-ui-xs text-foreground-subtlest hover:bg-surface-hover"
              }
            >
              {intl.formatMessage({
                id: candidate === "raw" ? "browserTraffic.rawView" : "browserTraffic.formattedView",
              })}
            </button>
          ))}
          <div className="mx-1 h-3 w-px bg-border" />
          {(
            [
              {
                mode: "stacked" as const,
                title: "browserTraffic.layoutStacked",
                Icon: SquareSplitVerticalIcon,
              },
              {
                mode: "split" as const,
                title: "browserTraffic.layoutSplit",
                Icon: SquareSplitHorizontalIcon,
              },
            ]
          ).map(({ mode, title, Icon }) => (
            <button
              key={mode}
              type="button"
              title={intl.formatMessage({ id: title })}
              onClick={() => setDetailLayout(mode)}
              className={
                detailLayout === mode
                  ? "rounded-md bg-selected p-1 text-foreground"
                  : "rounded-md p-1 text-foreground-subtlest hover:bg-surface-hover"
              }
            >
              <Icon className="size-3" />
            </button>
          ))}
        </div>
        <div className="flex items-center gap-1.5">
          <Button
            variant="outline"
            size="xs"
            title={intl.formatMessage({ id: "browserTraffic.sendToChatTitle" })}
            onClick={handleSendToChat}
          >
            <SendIcon className="size-3" />
            {intl.formatMessage({ id: "browserTraffic.sendToChat" })}
          </Button>
          <Button variant="outline" size="xs" onClick={handleCopyCurl}>
            <CopyIcon className="size-3" />
            {curlCopied
              ? intl.formatMessage({ id: "browserTraffic.copied" })
              : intl.formatMessage({ id: "browserTraffic.copyCurl" })}
          </Button>
        </div>
      </div>
      {detailMode === "raw" ? (
        <RawMessageView
          entry={entry}
          requestBody={body?.requestBody}
          responseBody={body?.responseBody}
          responseBase64Encoded={body?.responseBase64Encoded}
          responseContentType={body?.contentType}
          redact={redact}
          layout={detailLayout}
        />
      ) : (
        <div
          className={
            detailLayout === "split"
              ? "flex min-h-0 flex-1 flex-row gap-2 overflow-hidden"
              : "flex min-h-0 flex-1 flex-col gap-2 overflow-y-auto"
          }
        >
          <section
            className={
              detailLayout === "split"
                ? "flex min-w-0 flex-1 flex-col overflow-y-auto rounded-lg border border-border"
                : "rounded-lg border border-border"
            }
          >
            <div className="border-b border-border px-3 py-1.5 text-ui-sm font-medium">
              {intl.formatMessage({ id: "browserTraffic.request" })}
            </div>
            <div className="px-3 py-1.5 font-mono text-ui-sm text-foreground">
              {entry.method} {entry.path}
            </div>
            <div className="border-t border-border">
              <HeaderTable headers={entry.requestHeaders} redact={redact} />
              {requestBody ? (
                <div className="border-t border-border">
                  <TrafficBodyPreview text={requestBody} contentType={requestContentType} />
                </div>
              ) : null}
            </div>
          </section>
          <section
            className={
              detailLayout === "split"
                ? "flex min-w-0 flex-1 flex-col overflow-y-auto rounded-lg border border-border"
                : "rounded-lg border border-border"
            }
          >
            <div className="flex items-center justify-between border-b border-border px-3 py-1.5">
              <span className="text-ui-sm font-medium">
                {intl.formatMessage({ id: "browserTraffic.response" })}
              </span>
              <span
                className={cn("font-mono text-ui-xs", statusClassName(entry.status, entry.finished))}
              >
                {entry.status !== undefined ? `${entry.status} ${entry.statusText ?? ""}` : "…"}
              </span>
            </div>
            {entry.isWebSocket ? (
              <div className="px-3 py-2 text-ui-sm text-foreground-subtlest">WebSocket</div>
            ) : body === undefined ? (
              <div className="px-3 py-2 text-ui-sm text-foreground-subtlest">
                {intl.formatMessage({ id: "browserTraffic.bodyLoading" })}
              </div>
            ) : body.ok && body.responseBody !== undefined ? (
              <TrafficBodyPreview
                text={body.responseBody}
                contentType={body.contentType}
                base64Encoded={body.responseBase64Encoded}
              />
            ) : (
              <div className="px-3 py-2 text-ui-sm text-foreground-subtlest">
                {intl.formatMessage({ id: "browserTraffic.bodyEvicted" })}
              </div>
            )}
            <div className="border-t border-border">
              <HeaderTable headers={entry.responseHeaders} redact={redact} />
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
