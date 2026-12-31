import type { Metadata } from "next";
import { LogsPage } from "@/components/pages/logs-page";

export const metadata: Metadata = {
  title: "日志",
  description: "资产收集、渗透测试、模型调用与系统运行日志的筛选、详情与实时查看",
};

export default function Page() {
  return <LogsPage />;
}
