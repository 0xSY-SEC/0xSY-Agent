import type { Metadata } from "next";
import { Suspense } from "react";
import { TrafficPage } from "@/components/traffic/traffic-page";
import { Skeleton } from "@/components/ui/skeleton";

export const metadata: Metadata = {
  title: "流量",
  description: "HTTP 请求历史、实时抓包与请求/响应详情",
};

function TrafficFallback() {
  return (
    <div className="flex h-full min-h-0 flex-1 flex-col" role="status" aria-label="正在加载流量面板">
      <span className="sr-only">正在加载流量面板…</span>
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b px-3 py-3">
        <Skeleton className="h-control-sm w-32" />
        <Skeleton className="h-control-sm w-24" />
        <Skeleton className="h-control-sm w-24" />
        <Skeleton className="h-control-sm min-w-32 flex-1" />
        <Skeleton className="h-control-sm w-20" />
      </div>
      <div className="flex min-h-0 flex-1 flex-col lg:flex-row">
        <div className="flex min-h-0 min-w-0 flex-1 flex-col gap-2 p-3">
          {["r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8"].map((key) => (
            <div key={key} className="flex items-center gap-2">
              <Skeleton className="h-control-sm w-10 shrink-0" />
              <Skeleton className="h-control-sm w-16 shrink-0" />
              <Skeleton className="h-control-sm w-12 shrink-0" />
              <Skeleton className="h-control-sm flex-1" />
              <Skeleton className="h-control-sm w-12 shrink-0" />
            </div>
          ))}
        </div>
        <div className="hidden min-h-0 shrink-0 flex-col gap-3 border-l p-3 lg:flex lg:w-[38%]">
          <Skeleton className="h-control w-1/2" />
          <Skeleton className="h-control-xs w-1/3" />
          <Skeleton className="min-h-24 flex-1 rounded-md" />
          <Skeleton className="min-h-24 flex-1 rounded-md" />
        </div>
      </div>
    </div>
  );
}

export default function Page() {
  return (
    <Suspense fallback={<TrafficFallback />}>
      <TrafficPage />
    </Suspense>
  );
}
