import type { Metadata } from "next";
import { UsagePage } from "@/components/pages/usage-page";

export const metadata: Metadata = {
  title: "AI 用量监测",
  description: "谁在用什么模型、消耗了多少 Token",
};

export default function Page() {
  return <UsagePage />;
}
