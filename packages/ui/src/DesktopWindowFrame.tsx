import { memo, type ReactNode } from "react";
import { cn } from "@/components/lib/utils.js";

export const DesktopWindowFrame = memo(function DesktopWindowFrameComponent({
  title: _title,
  children,
  actions: _actions,
  tabBar: _tabBar,
  isDesktop = false,
  isMacDesktop = false,
  isWindowsDesktop = false,
  acrylicRootSurface = false,
  customBackground = false,
  headerTestId: _headerTestId,
  showHeader: _showHeader = isDesktop,
}: {
  title: string;
  children: ReactNode;
  topBar?: ReactNode;
  actions?: ReactNode;
  /** 标签栏插槽，渲染在 header 内标题后面 */
  tabBar?: ReactNode;
  isDesktop?: boolean;
  isMacDesktop?: boolean;
  isWindowsDesktop?: boolean;
  /**
   * 窗口级亚克力是否激活（效果开启 + 平台材质可用，见 useDesktopWindowMaterialSync）。
   * 仅 Windows 换用半透明根面 token；macOS 继续用既有半透明 alt（vibrancy 常开）。
   * 材质不可用时必须为 false——Windows 关材质后窗口是不透明底，半透明根面会混出异常色。
   */
  acrylicRootSurface?: boolean;
  /**
   * 自定义背景图激活：背景层画在应用内部内容之下，不依赖 OS 材质，
   * 因此任何平台（含 Win10/Linux/Web）都可以安全使用半透明根面。
   */
  customBackground?: boolean;
  headerTestId?: string;
  showHeader?: boolean;
}) {
  const isLinuxDesktop = isDesktop && !isMacDesktop && !isWindowsDesktop;
  const usesOpaqueRootSurface = !isDesktop || isWindowsDesktop || isLinuxDesktop;
  const usesAcrylicRootSurface =
    (acrylicRootSurface && isWindowsDesktop) || customBackground === true;

  return (
    <div
      className={cn(
        // 手机浏览器的 100vh 会把地址栏区域算进页面高度，
        // 远控页底部输入框容易被挤到可视区外。动态视口高度能跟随浏览器 chrome 收放，桌面端视觉不变。
        "flex h-dvh flex-col overflow-hidden border-border text-foreground",
        // Linux BrowserWindow 的不透明底色会把最外层恢复为直角。
        // 外壳 16px 与内层 12px 面板及 4px inset 构成同心圆。Linux 合成器在原生拖拽/缩放时
        // 可能短暂丢失 overflow 圆角，额外使用同半径 clip-path 固定合成裁切；最大化时两者一起归零。
        isLinuxDesktop &&
          "rounded-[16px] [clip-path:inset(0_round_16px)] platform-linux-window-maximized:rounded-none platform-linux-window-maximized:[clip-path:inset(0)]",
        // 窗口级亚克力：Windows 材质激活时换半透明根面（effects-acrylic-window 变量块提供
        // --color-background-acrylic），DWM acrylic 从根面透出；macOS 维持 vibrancy 的 alt。
        usesAcrylicRootSurface
          ? "bg-background-acrylic"
          : usesOpaqueRootSurface
            ? "bg-background-win-alt"
            : "bg-background-alt",
      )}
      data-desktop-window-frame="true"
    >
      <div className="relative flex-1 min-h-0 w-full">{children}</div>
    </div>
  );
});
