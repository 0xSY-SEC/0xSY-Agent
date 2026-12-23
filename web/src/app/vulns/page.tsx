import type { Metadata } from "next";
import { VulnsPage } from "@/components/pages/vulns-page";

export const metadata: Metadata = {
  title: "漏洞库",
  description: "AI 测试流量后写入的漏洞与测试结论",
};

export default function Page() {
  return <VulnsPage />;
}
