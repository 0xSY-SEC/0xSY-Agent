import type { Metadata } from "next";
import { SettingsPage } from "@/components/pages/settings-page";

export const metadata: Metadata = {
  title: "设置",
  description: "环境信息与控制台偏好",
};

export default function Page() {
  return <SettingsPage />;
}
