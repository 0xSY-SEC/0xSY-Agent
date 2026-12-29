import { Loader2 } from "lucide-react";
import type { Metadata } from "next";
import { Suspense } from "react";
import { TrafficPage } from "@/components/traffic/traffic-page";

export const metadata: Metadata = {
  title: "流量",
  description: "HTTP 请求历史、实时抓包与请求/响应详情",
};

function TrafficFallback() {
  return (
    <div className="flex h-full min-h-0 flex-1 items-center justify-center gap-2 text-muted-foreground" role="status">
      <Loader2 className="size-icon animate-spin" />
      <span className="text-xs">正在加载流量面板…</span>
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
