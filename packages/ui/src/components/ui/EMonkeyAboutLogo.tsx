import { cn } from "@/components/lib/utils.js";
import brandLogoUrl from "@/assets/brand-logo.svg";
import brandLogoLightUrl from "@/assets/brand-logo-light.svg";

/**
 * 品牌展示位统一入口：用户提供的透明底 SVG 文字标（宽高比约 6:1，黑字 + 青S + 紫Y）。
 * 深色主题黑字不可读（对比度 ~1.2:1），自动切换浅色字变体（青/紫保留，明暗底都可辨）。
 * tone="onDark" 用于固定深色容器（欢迎页 logo 壳），强制浅字版。
 * 调用方按高度约束尺寸（h-* w-auto），避免固定宽度把 6:1 长标压扁。
 */
export function EMonkeyAboutLogo({
  className,
  tone = "auto",
}: {
  className?: string;
  tone?: "auto" | "onDark";
}) {
  if (tone === "onDark") {
    return (
      <img
        src={brandLogoLightUrl}
        alt="0xSY Agent"
        className={cn("h-auto w-auto object-contain", className)}
        draggable={false}
      />
    );
  }
  return (
    <>
      <img
        src={brandLogoUrl}
        alt="0xSY Agent"
        className={cn("h-auto w-auto object-contain dark:hidden", className)}
        draggable={false}
      />
      <img
        src={brandLogoLightUrl}
        alt="0xSY Agent"
        className={cn("hidden h-auto w-auto object-contain dark:block", className)}
        draggable={false}
      />
    </>
  );
}

export function EMonkeyWordmarkLogo({ className }: { className?: string }) {
  return <EMonkeyAboutLogo className={className} />;
}
