import type { Metadata } from "next";
import { InterceptsPage } from "@/components/pages/intercepts-page";

export const metadata: Metadata = {
  title: "拦截记录",
  description: "危险操作拦截、审批与拒绝记录",
};

export default function Page() {
  return <InterceptsPage />;
}
