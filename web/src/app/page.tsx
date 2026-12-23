import type { Metadata } from "next";
import { OverviewPage } from "@/components/pages/overview-page";

export const metadata: Metadata = {
  title: "概览",
  description: "0xSY Agent 控制台概览：环境状态与最近会话",
};

export default function Page() {
  return <OverviewPage />;
}
