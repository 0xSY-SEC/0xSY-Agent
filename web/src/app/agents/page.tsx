import type { Metadata } from "next";
import { AgentsPage } from "@/components/pages/agents-page";

export const metadata: Metadata = {
  title: "Agents",
  description: "可调度的子 Agent",
};

export default function Page() {
  return <AgentsPage />;
}
