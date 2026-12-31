import type { Metadata } from "next";
import { Suspense } from "react";
import { ChatPage } from "@/components/chat/chat-page";
import { Skeleton } from "@/components/ui/skeleton";

export const metadata: Metadata = {
  title: "对话",
  description: "与 0xSY Agent 对话，支持流式回复与工具调用可视化",
};

function ChatFallback() {
  return (
    <div className="flex h-full min-h-0 flex-1 flex-col" role="status" aria-label="正在加载对话">
      <span className="sr-only">正在加载对话</span>
      <div className="flex shrink-0 items-center gap-2 border-b px-4 py-2 md:px-6">
        <Skeleton className="h-control-sm w-24" />
        <Skeleton className="h-control-sm w-32" />
        <Skeleton className="h-control-sm w-20" />
        <Skeleton className="ml-auto h-control-sm w-24" />
      </div>
      <div className="flex min-h-0 flex-1 flex-col gap-4 px-4 py-5 md:px-6">
        <div className="mx-auto flex w-full max-w-3xl flex-1 flex-col gap-4">
          <Skeleton className="ml-auto h-control-lg w-2/3 max-w-md rounded-lg" />
          <div className="space-y-2">
            <Skeleton className="h-control-xs w-1/3" />
            <Skeleton className="h-control-xs w-full" />
            <Skeleton className="h-control-xs w-4/5" />
          </div>
        </div>
        <div className="mx-auto flex w-full max-w-3xl flex-col gap-2">
          <Skeleton className="h-control-lg w-full rounded-lg" />
        </div>
      </div>
    </div>
  );
}

export default function Page() {
  return (
    <Suspense fallback={<ChatFallback />}>
      <ChatPage />
    </Suspense>
  );
}
