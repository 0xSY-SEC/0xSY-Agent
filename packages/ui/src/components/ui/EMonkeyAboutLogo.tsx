import { cn } from "@/components/lib/utils.js";
import brandLogoUrl from "@/assets/brand-logo.png";

/**
 * 品牌展示位统一使用用户提供的宽幅 logo（brand-logo.png，白底文字标）。
 * 原几何猴脸 SVG 备份在 scripts/brand/emonkey-mark.svg，需要时可在脚本里重新生成。
 */
export function EMonkeyAboutLogo({ className }: { className?: string }) {
  return (
    <img
      src={brandLogoUrl}
      alt="EMonkey Agent"
      className={cn("h-auto w-auto object-contain", className)}
      draggable={false}
    />
  );
}

export function EMonkeyWordmarkLogo({ className }: { className?: string }) {
  return <EMonkeyAboutLogo className={className} />;
}
