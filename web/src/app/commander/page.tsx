import type { Metadata } from "next";
import { Suspense } from "react";
import { ChatPage } from "@/components/chat/chat-page";
import { Skeleton } from "@/components/ui/skeleton";

export const metadata: Metadata = {
  title: "指挥",
  description: "与主控 Agent「指挥」对话：对接 0xSY Recon 下发资产收集任务并派发渗透测试",
};

function CommanderFallback() {
  return (
    <div className="flex h-full min-h-0 flex-1 flex-col gap-4 p-6" role="status" aria-label="正在加载指挥">
      <Skeleton className="h-control-sm w-40" />
      <Skeleton className="mx-auto h-control-lg w-full max-w-xl" />
      <Skeleton className="mx-auto mt-auto h-control-lg w-full max-w-3xl" />
    </div>
  );
}

export default function Page() {
  return (
    <Suspense fallback={<CommanderFallback />}>
      <ChatPage commander />
    </Suspense>
  );
}
