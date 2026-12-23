import type { Metadata } from "next";
import { TasksPage } from "@/components/pages/tasks-page";

export const metadata: Metadata = {
  title: "任务",
  description: "后台任务与调度",
};

export default function Page() {
  return <TasksPage />;
}
