import { useEffect, useState, useCallback } from "react";

export type Theme = "light" | "dark" | "zai-light" | "zai-dark" | "system";
export type ResolvedTheme = "light" | "dark";

/**
 * 界面效果：独立于主题深浅的外观开关。
 * standard = 纯色表面；acrylic = 浮层/根面半透明磨砂（窗口级磨砂需 OS 材质支持，
 * 由根面三态门控决定，见 DESIGN.md「Appearance Effects」）。
 */
export type InterfaceEffect = "standard" | "acrylic";

const STORAGE_KEY = "zcode-theme";
const INTERFACE_EFFECT_STORAGE_KEY = "zcode-interface-effect";
/** 磨砂效果在 documentElement 上的 class；窗口级半透明另用 effects-acrylic-window（材质可用时叠加）。 */
export const INTERFACE_EFFECT_CLASS = "effects-acrylic";
export const ACRYLIC_WINDOW_SURFACE_CLASS = "effects-acrylic-window";
const BROWSER_THEME_SURFACE_ATTRIBUTE = "data-zcode-browser-theme-surface";

function getSystemTheme(): ResolvedTheme {
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export function resolveTheme(theme: Theme): ResolvedTheme {
  if (theme === "system") {
    return getSystemTheme();
  }

  return theme === "dark" || theme === "zai-dark" ? "dark" : "light";
}

export function normalizeThemePreference(theme: Theme): Theme {
  if (theme === "dark") return "zai-dark";
  if (theme === "light") return "zai-light";
  return theme;
}

function setThemeMetaContent(name: "theme-color" | "color-scheme", content: string) {
  let meta = document.querySelector<HTMLMetaElement>(`meta[name="${name}"]`);
  if (!meta) {
    meta = document.createElement("meta");
    meta.name = name;
    document.head.append(meta);
  }
  meta.content = content;
}

function syncBrowserThemeSurface(resolved: ResolvedTheme) {
  const root = document.documentElement;
  if (
    typeof root.hasAttribute !== "function" ||
    !root.hasAttribute(BROWSER_THEME_SURFACE_ATTRIBUTE)
  ) {
    return;
  }

  // Electron 为 vibrancy 保持透明根背景，但普通浏览器需要从文档根和标准 meta
  // 获得页面主题。只切换 React 的 dark class 会让浏览器工具栏、原生控件和 overscroll 留在旧主题。
  root.setAttribute(BROWSER_THEME_SURFACE_ATTRIBUTE, resolved);
  root.style.colorScheme = resolved;
  setThemeMetaContent("color-scheme", resolved);

  const background = getComputedStyle(root).getPropertyValue("--color-background").trim();
  if (background) {
    setThemeMetaContent("theme-color", background);
  }
}

export function applyTheme(theme: Theme) {
  const resolved = resolveTheme(theme);
  const appliedTheme =
    theme === "system"
      ? resolved === "dark"
        ? "zai-dark"
        : "zai-light"
      : normalizeThemePreference(theme);
  document.documentElement.classList.toggle("dark", resolved === "dark");
  document.documentElement.classList.toggle("theme-zai-light", appliedTheme === "zai-light");
  document.documentElement.classList.toggle("theme-zai-dark", appliedTheme === "zai-dark");
  syncBrowserThemeSurface(resolved);
}

function isTheme(value: string | null): value is Theme {
  return (
    value === "light" ||
    value === "dark" ||
    value === "zai-light" ||
    value === "zai-dark" ||
    value === "system"
  );
}

export function isInterfaceEffect(value: string | null): value is InterfaceEffect {
  return value === "standard" || value === "acrylic";
}

export function normalizeInterfaceEffect(effect: InterfaceEffect): InterfaceEffect {
  return isInterfaceEffect(effect) ? effect : "standard";
}

/** 引导期读取持久化的界面效果偏好（无效值回退 standard）。 */
export function readStoredInterfaceEffect(): InterfaceEffect {
  if (typeof window === "undefined" || typeof localStorage === "undefined") {
    return "standard";
  }
  return normalizeInterfaceEffect(
    isInterfaceEffect(localStorage.getItem(INTERFACE_EFFECT_STORAGE_KEY))
      ? (localStorage.getItem(INTERFACE_EFFECT_STORAGE_KEY) as InterfaceEffect)
      : "standard",
  );
}

function prefersReducedTransparency(): boolean {
  return (
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-transparency: reduce)").matches
  );
}

/**
 * 应用界面效果：acrylic 且用户未开启"减少透明度"时挂 effects-acrylic class。
 * 无障碍偏好优先于外观偏好——reduced-transparency 下保持纯色表面。
 */
export function applyInterfaceEffect(effect: InterfaceEffect) {
  const enabled = effect === "acrylic" && !prefersReducedTransparency();
  document.documentElement.classList.toggle(INTERFACE_EFFECT_CLASS, enabled);
  if (!enabled) {
    document.documentElement.classList.remove(ACRYLIC_WINDOW_SURFACE_CLASS);
  }
}

/**
 * 窗口级半透明根面开关：仅当效果为 acrylic 且平台材质（Win11 acrylic / macOS vibrancy）
 * 确认可用时由根面层叠加 effects-acrylic-window。材质不可用时必须移除——
 * 实测（2026-09-21 spike）Windows 关闭材质后窗口退化为不透明底，半透明 token 会混出异常底色。
 */
export function applyAcrylicWindowSurface(enabled: boolean) {
  const effectActive = document.documentElement.classList.contains(INTERFACE_EFFECT_CLASS);
  document.documentElement.classList.toggle(ACRYLIC_WINDOW_SURFACE_CLASS, enabled && effectActive);
}

/**
 * 磨砂不透明度：0（完全透明，只剩系统模糊的"纯磨砂玻璃"）~ 0.95（接近纯色）。
 * 注意 DWM acrylic 自带强模糊：任何档位下窗后"文字"都不可读（只能辨色块），这是系统材质行为。
 */
export const ACRYLIC_OPACITY_STORAGE_KEY = "zcode-acrylic-opacity";
export const DEFAULT_ACRYLIC_OPACITY = 0.55;
export const MIN_ACRYLIC_OPACITY = 0;
export const MAX_ACRYLIC_OPACITY = 0.95;

export function clampAcrylicOpacity(opacity: number): number {
  if (!Number.isFinite(opacity)) {
    return DEFAULT_ACRYLIC_OPACITY;
  }
  return Math.min(MAX_ACRYLIC_OPACITY, Math.max(MIN_ACRYLIC_OPACITY, opacity));
}

export function readStoredAcrylicOpacity(): number {
  if (typeof window === "undefined" || typeof localStorage === "undefined") {
    return DEFAULT_ACRYLIC_OPACITY;
  }
  const raw = localStorage.getItem(ACRYLIC_OPACITY_STORAGE_KEY);
  // 下限为 0 后 Number(null)===0 会被当成合法值，必须先判"从未设置"再解析。
  if (raw === null || raw.trim() === "") {
    return DEFAULT_ACRYLIC_OPACITY;
  }
  return clampAcrylicOpacity(Number(raw));
}

/** 写到 documentElement 的 --acrylic-opacity；styles.css 的亚克力变量块按它 color-mix。 */
export function applyAcrylicOpacity(opacity: number) {
  document.documentElement.style.setProperty(
    "--acrylic-opacity",
    String(clampAcrylicOpacity(opacity)),
  );
}

export function useTheme() {
  const [theme, setThemeState] = useState<Theme>(() => {
    const saved = localStorage.getItem(STORAGE_KEY);
    // 默认主题统一收敛到 Zai dark，避免旧 hook 兜底值和 Zustand store 默认值分叉。
    return isTheme(saved) ? normalizeThemePreference(saved) : "zai-dark";
  });

  const setTheme = useCallback((t: Theme) => {
    const normalizedTheme = normalizeThemePreference(t);
    localStorage.setItem(STORAGE_KEY, normalizedTheme);
    setThemeState(normalizedTheme);
    applyTheme(normalizedTheme);
  }, []);

  // 初始化 + system 模式下监听系统偏好变化
  useEffect(() => {
    applyTheme(theme);

    if (theme !== "system") return;

    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const handler = () => applyTheme("system");
    mq.addEventListener("change", handler);
    return () => mq.removeEventListener("change", handler);
  }, [theme]);

  return { theme, setTheme } as const;
}
