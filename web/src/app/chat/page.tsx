import { Loader2 } from "lucide-react";
import type { Metadata } from "next";
import { Suspense } from "react";
import { ChatPage } from "@/components/chat/chat-page";

export const metadata: Metadata = {
  title: "对话",
  description: "与 0xSY Agent 对话，支持流式回复与工具调用可视化",
};

function ChatFallback() {
  return (
    <div className="flex h-full flex-1 items-center justify-center text-muted-foreground" role="status">
      <Loader2 className="size-icon animate-spin" />
      <span className="sr-only">正在加载对话</span>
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
