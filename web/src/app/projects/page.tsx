import type { Metadata } from "next";
import { ProjectsPage } from "@/components/projects/projects-page";

export const metadata: Metadata = {
  title: "项目",
  description: "项目容器、工作目录与数据归属管理",
};

export default function Page() {
  return <ProjectsPage />;
}
