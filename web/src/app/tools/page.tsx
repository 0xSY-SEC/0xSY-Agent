import type { Metadata } from "next";
import { ToolsPage } from "@/components/pages/tools-page";

export const metadata: Metadata = {
  title: "工具",
  description: "Agent 可调用的工具",
};

export default function Page() {
  return <ToolsPage />;
}
