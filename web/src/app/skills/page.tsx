import type { Metadata } from "next";
import { SkillsPage } from "@/components/pages/skills-page";

export const metadata: Metadata = {
  title: "技能",
  description: "可复用的技能包",
};

export default function Page() {
  return <SkillsPage />;
}
