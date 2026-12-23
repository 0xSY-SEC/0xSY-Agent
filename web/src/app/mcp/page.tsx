import type { Metadata } from "next";
import { McpPage } from "@/components/pages/mcp-page";

export const metadata: Metadata = {
  title: "MCP",
  description: "MCP 服务器管理",
};

export default function Page() {
  return <McpPage />;
}
