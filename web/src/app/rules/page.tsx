import type { Metadata } from "next";
import { RulesPage } from "@/components/pages/rules-page";

export const metadata: Metadata = {
  title: "JS 规则",
  description: "JS 敏感信息规则（与 0xSY Recon 共享同一规则文件）",
};

export default function Page() {
  return <RulesPage />;
}
