import type { Metadata } from "next";
import { FilesPage } from "@/components/pages/files-page";

export const metadata: Metadata = {
  title: "文件",
  description: "浏览当前项目工作目录并预览文件内容",
};

export default function Page() {
  return <FilesPage />;
}
