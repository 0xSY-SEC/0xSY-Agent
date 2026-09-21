import { useEffect, useState, useCallback } from "react";

export type Theme = "light" | "dark" | "zai-light" | "zai-dark" | "system";
export type ResolvedTheme = "light" | "dark";

/**
 * 外观半透明体系（2026-09-21 重构：两个独立控件取代原「界面效果」三选一）：
 * ① 背景不透明度 backgroundOpacity（0 全透 ~ 1 不透明）：低于 1 时挂 effects-acrylic，
 *    应用表面（含浮层）按该值半透明；1 = 纯色（等价旧 standard）。
 * ② 启用亚克力材料 acrylicMaterialEnabled：仅控制 OS 级窗口磨砂（Win11 backgroundMaterial /
 *    macOS vibrancy），由根面层在材质可用时叠加 effects-acrylic-window。
 * 旧键迁移：zcode-interface-effect=acrylic → 沿用旧不透明度；standard/未设置 → 1（不透明）。
 */
const STORAGE_KEY = "zcode-theme";
const LEGACY_INTERFACE_EFFECT_STORAGE_KEY = "zcode-interface-effect";
const LEGACY_ACRYLIC_OPACITY_STORAGE_KEY = "zcode-acrylic-opacity";
/** 表面半透明激活标记（不透明度 < 1）；窗口级半透明另用 effects-acrylic-window（材质可用时叠加）。 */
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

/**
 * 背景不透明度：0（全透，纯磨砂玻璃观感）~ 1（不透明，等价旧「标准」模式）。
 * 注意 DWM acrylic 自带强模糊：任何档位下窗后"文字"都不可读（只能辨色块），这是系统材质行为。
 */
export const BACKGROUND_OPACITY_STORAGE_KEY = "zcode-background-opacity";
export const DEFAULT_BACKGROUND_OPACITY = 1;
export const LEGACY_DEFAULT_ACRYLIC_OPACITY = 0.55;

export function normalizeBackgroundOpacity(opacity: number): number {
  if (!Number.isFinite(opacity)) {
    return DEFAULT_BACKGROUND_OPACITY;
  }
  return Math.min(1, Math.max(0, opacity));
}

/** 引导期读取：优先新键；否则从旧「界面效果/磨砂不透明度」迁移。 */
export function readStoredBackgroundOpacity(): number {
  if (typeof window === "undefined" || typeof localStorage === "undefined") {
    return DEFAULT_BACKGROUND_OPACITY;
  }
  const raw = localStorage.getItem(BACKGROUND_OPACITY_STORAGE_KEY);
  if (raw !== null && raw.trim() !== "") {
    return normalizeBackgroundOpacity(Number(raw));
  }
  if (localStorage.getItem(LEGACY_INTERFACE_EFFECT_STORAGE_KEY) !== "acrylic") {
    return DEFAULT_BACKGROUND_OPACITY;
  }
  const legacy = localStorage.getItem(LEGACY_ACRYLIC_OPACITY_STORAGE_KEY);
  // 旧下限 0：Number(null)===0 会误判为合法值，先判空再解析。
  if (legacy === null || legacy.trim() === "") {
    return LEGACY_DEFAULT_ACRYLIC_OPACITY;
  }
  return normalizeBackgroundOpacity(Number(legacy));
}

/**
 * 应用背景不透明度：写 --acrylic-opacity，并在 < 1 且用户未开启"减少透明度"时挂
 * effects-acrylic class。无障碍偏好优先于外观偏好——reduced-transparency 下保持纯色表面。
 */
export function applyBackgroundOpacity(opacity: number) {
  const normalized = normalizeBackgroundOpacity(opacity);
  document.documentElement.style.setProperty("--acrylic-opacity", String(normalized));
  const enabled = normalized < 1 && !prefersReducedTransparency();
  document.documentElement.classList.toggle(INTERFACE_EFFECT_CLASS, enabled);
  if (!enabled) {
    document.documentElement.classList.remove(ACRYLIC_WINDOW_SURFACE_CLASS);
  }
}

export const ACRYLIC_MATERIAL_STORAGE_KEY = "zcode-acrylic-material";

/** 引导期读取亚克力材料开关：未设置时从旧「界面效果」迁移（acrylic=开）。 */
export function readStoredAcrylicMaterialEnabled(): boolean {
  if (typeof window === "undefined" || typeof localStorage === "undefined") {
    return false;
  }
  const raw = localStorage.getItem(ACRYLIC_MATERIAL_STORAGE_KEY);
  if (raw === "1") return true;
  if (raw === "0") return false;
  return localStorage.getItem(LEGACY_INTERFACE_EFFECT_STORAGE_KEY) === "acrylic";
}

function prefersReducedTransparency(): boolean {
  return (
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-transparency: reduce)").matches
  );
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
