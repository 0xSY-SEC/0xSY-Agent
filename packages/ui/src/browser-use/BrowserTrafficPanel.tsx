import { useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { EyeIcon, EyeOffIcon } from "lucide-react";
import type { BrowserTrafficEntry } from "@zcode/shared";
import { cn } from "@/components/lib/utils.js";
import { Button } from "@/components/ui/button.js";
import { Input } from "@/components/ui/input.js";
import { useOptionalPlatform } from "@/hooks/usePlatform.js";
import { useZCodeIntl } from "@/i18n/IntlProvider.js";
import { useTrafficStore } from "@/browser-use/useTrafficStore.js";
import { statusClassName } from "@/browser-use/browserTrafficPreview.js";
import { BrowserTrafficDetail } from "@/browser-use/BrowserTrafficDetail.js";

/**
 * AI 受控浏览器流量面板（Burp 式 HTTP History）。
 *
 * 数据链路：main browserTrafficStore（CDP Network 观测）→ BrowserViewTrafficUpdated
 * 批量推送 → useTrafficStore。订阅由 App 层的 initBrowserTrafficSubscription 全局挂载
 * （面板可能未打开/被关闭，权威事件不能丢）；本面板只是 store 的一个视图，
 * 清空/暂停走 main authority 保持两端一致。条目详情在 BrowserTrafficDetail。
 */

function formatSize(bytes: number | undefined): string {
  if (bytes === undefined) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}



export function BrowserTrafficPanel() {
  const { intl } = useZCodeIntl();
  const platform = useOptionalPlatform();
  const entryMap = useTrafficStore((state) => state.entryMap);
  const orderedIds = useTrafficStore((state) => state.orderedIds);
  const totalRecorded = useTrafficStore((state) => state.totalRecorded);
  const paused = useTrafficStore((state) => state.paused);
  const redact = useTrafficStore((state) => state.redactSensitive);
  const setRedactSensitive = useTrafficStore((state) => state.setRedactSensitive);
  const selectedId = useTrafficStore((state) => state.selectedId);
  const select = useTrafficStore((state) => state.select);
  const setPaused = useTrafficStore((state) => state.setPaused);
  const clearLocal = useTrafficStore((state) => state.clearLocal);
  const [filter, setFilter] = useState("");

  const subscribeAvailable = Boolean(platform?.onBrowserViewTrafficUpdated);

  // zustand v5 的 selector 必须返回稳定引用：selector 里现场建数组会被
  // useSyncExternalStore 视为每次快照都变化，直接触发无限重渲染
  // （Maximum update depth exceeded）。因此订阅原始 slice，再用 useMemo 派生。
  const allEntries = useMemo(() => {
    const list: BrowserTrafficEntry[] = [];
    for (let index = orderedIds.length - 1; index >= 0; index -= 1) {
      const entry = entryMap[orderedIds[index] as string];
      if (entry) list.push(entry);
    }
    return list;
  }, [entryMap, orderedIds]);
  const entries = useMemo(() => {
    const keyword = filter.trim().toLowerCase();
    if (!keyword) return allEntries;
    return allEntries.filter((entry) => {
      if (String(entry.status ?? "").includes(keyword)) return true;
      return `${entry.method} ${entry.host} ${entry.path} ${entry.url}`
        .toLowerCase()
        .includes(keyword);
    });
  }, [allEntries, filter]);

  const selectedEntry = selectedId !== null ? entryMap[selectedId] : undefined;

  const listRef = useRef<HTMLDivElement>(null);
  const virtualizer = useVirtualizer({
    count: entries.length,
    getScrollElement: () => listRef.current,
    estimateSize: () => 26,
    overscan: 12,
  });

  const handlePauseToggle = () => {
    const next = !paused;
    setPaused(next);
    platform?.browserViewTrafficControl?.(next ? "pause" : "resume");
  };

  const handleClear = () => {
    clearLocal();
    platform?.browserViewTrafficControl?.("clear");
  };

  if (!subscribeAvailable) {
    return (
      <div className="flex h-full items-center justify-center px-6 text-center text-ui-sm text-foreground-subtlest">
        {intl.formatMessage({ id: "browserTraffic.desktopOnly" })}
      </div>
    );
  }

  return (
    <div className="flex h-full min-h-0 flex-col gap-2 p-2">
      <div className="flex shrink-0 items-center gap-2">
        <Input
          value={filter}
          onChange={(event) => setFilter(event.target.value)}
          placeholder={intl.formatMessage({ id: "browserTraffic.filter" })}
          className="h-7 text-ui-sm"
        />
        <Button
          variant="outline"
          size="icon-xs"
          title={intl.formatMessage({
            id: redact ? "browserTraffic.redactOn" : "browserTraffic.redactOff",
          })}
          onClick={() => setRedactSensitive(!redact)}
        >
          {redact ? <EyeOffIcon className="size-3" /> : <EyeIcon className="size-3" />}
        </Button>
        <Button variant="outline" size="xs" onClick={handlePauseToggle}>
          {paused
            ? intl.formatMessage({ id: "browserTraffic.resume" })
            : intl.formatMessage({ id: "browserTraffic.pause" })}
        </Button>
        <Button variant="outline" size="xs" onClick={handleClear}>
          {intl.formatMessage({ id: "browserTraffic.clear" })}
        </Button>
      </div>
      <div className="flex shrink-0 justify-between px-1 font-mono text-ui-xs text-foreground-subtlest">
        <span>{entries.length}</span>
        <span>{totalRecorded}</span>
      </div>
      <div
        ref={listRef}
        className="min-h-0 flex-1 overflow-y-auto rounded-lg border border-border"
        data-browser-traffic-list
      >
        {entries.length === 0 ? (
          <div className="flex h-full items-center justify-center px-6 text-center text-ui-sm text-foreground-subtlest">
            {intl.formatMessage({ id: "browserTraffic.empty" })}
          </div>
        ) : (
          <div style={{ height: virtualizer.getTotalSize(), position: "relative" }}>
            {virtualizer.getVirtualItems().map((item) => {
              const entry = entries[item.index] as BrowserTrafficEntry;
              const active = entry.id === selectedId;
              return (
                <button
                  type="button"
                  key={entry.id}
                  onClick={() => select(active ? null : entry.id)}
                  className={cn(
                    "absolute start-0 end-0 flex h-[26px] items-center gap-2 px-2 text-left",
                    active ? "bg-selected" : "hover:bg-surface-hover",
                  )}
                  style={{ transform: `translateY(${item.start}px)` }}
                >
                  <span
                    className="w-9 shrink-0 text-right font-mono text-ui-xs text-foreground-subtlest"
                    title={entry.id}
                  >
                    {entry.seq}
                  </span>
                  <span className="w-10 shrink-0 truncate font-mono text-ui-xs text-foreground-subtle">
                    {entry.method}
                  </span>
                  <span
                    className={cn(
                      "w-9 shrink-0 text-right font-mono text-ui-xs",
                      statusClassName(entry.status, entry.finished),
                    )}
                  >
                    {entry.status ?? (entry.failure ? "ERR" : "…")}
                  </span>
                  <span className="min-w-0 flex-1 truncate font-mono text-ui-xs">
                    <span className="text-foreground">{entry.host}</span>
                    <span className="text-foreground-subtlest">{entry.path}</span>
                  </span>
                  <span className="shrink-0 font-mono text-ui-xs text-foreground-subtlest">
                    {formatSize(entry.responseBodySize ?? entry.requestBodySize)}
                  </span>
                </button>
              );
            })}
          </div>
        )}
      </div>
      {selectedEntry ? (
        <div className="flex h-[45%] min-h-0 shrink-0">
          <BrowserTrafficDetail entry={selectedEntry} />
        </div>
      ) : null}
    </div>
  );
}
