import { useEffect } from "react";
import type { DesktopWindowChromeState, IPlatformService } from "@zcode/shared";
import { logger } from "@/logger.js";
import { applyAcrylicWindowSurface, type InterfaceEffect } from "@/useTheme.js";

/**
 * 判断窗口级亚克力材质是否可用：
 * - macOS：vibrancy 创建时常开，恒可用；
 * - Windows：仅 Win11（build ≥ 22000）支持 backgroundMaterial，复用 chrome state 的
 *   supportsNativeRoundedCorners（同为 build ≥ 22000 判定，desktopWindowChromeState.ts）；
 * - Linux / Web：不可用（Web 无 isDesktop 标记）。
 */
export function resolveWindowMaterialSupported({
  isDesktop = false,
  isMacDesktop = false,
  isWindowsDesktop = false,
  chromeState,
}: {
  isDesktop?: boolean;
  isMacDesktop?: boolean;
  isWindowsDesktop?: boolean;
  chromeState: DesktopWindowChromeState | null | undefined;
}): boolean {
  if (!isDesktop) {
    return false;
  }
  if (isMacDesktop) {
    return true;
  }
  return isWindowsDesktop && (chromeState?.supportsNativeRoundedCorners ?? false);
}

/**
 * 窗口级亚克力联动：界面效果为 acrylic 且平台材质可用时，
 * ① 挂 effects-acrylic-window（CSS 侧启用半透明根面/内容 token）；
 * ② Windows 上同步 OS 材质（acrylic / none）——材质关闭时窗口退化为不透明底
 * （2026-09-21 spike 实测），必须与根面 token 同步切换，否则半透明会混出异常底色。
 * macOS 无需动态切换（vibrancy 常开），只挂 CSS class。
 */
export function useDesktopWindowMaterialSync({
  enabled,
  isDesktop,
  isMacDesktop,
  isWindowsDesktop,
  platform,
  chromeState,
  interfaceEffect,
}: {
  enabled: boolean;
  isDesktop?: boolean;
  isMacDesktop?: boolean;
  isWindowsDesktop?: boolean;
  platform: IPlatformService;
  chromeState: DesktopWindowChromeState | null | undefined;
  interfaceEffect: InterfaceEffect;
}) {
  const supported = resolveWindowMaterialSupported({
    isDesktop,
    isMacDesktop,
    isWindowsDesktop,
    chromeState,
  });
  const active = enabled && interfaceEffect === "acrylic" && supported;

  useEffect(() => {
    if (!enabled || !isDesktop) {
      return;
    }

    let disposed = false;
    applyAcrylicWindowSurface(active);

    if (isWindowsDesktop && platform.setWindowMaterial) {
      platform
        .setWindowMaterial(active ? "acrylic" : "none")
        .catch((error) => {
          if (disposed) {
            return;
          }
          logger.warn("[window-material] 同步窗口材质失败", { active, error });
        });
    }

    return () => {
      disposed = true;
    };
  }, [enabled, isDesktop, isWindowsDesktop, active, platform]);
}
