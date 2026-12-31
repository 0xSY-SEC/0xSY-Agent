import type { Metadata } from "next";
import { AssetsPage } from "@/components/pages/assets-page";

export const metadata: Metadata = {
  title: "资产",
  description: "资产收集与看板：域名、子域名、IP、证书、企业与接口资产及来源记录",
};

export default function Page() {
  return <AssetsPage />;
}
