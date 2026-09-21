/**
 * 自定义背景图：图片以 dataURL 形式持久化（localStorage + 广播），
 * 渲染层画在窗口内容之下，表面族半透明 token（.effects-custom-bg 复用
 * .effects-acrylic-window 的变量块）让内容透出背景。
 *
 * 依赖 .effects-acrylic（界面效果=磨砂）存在——背景行只在磨砂模式下展示；
 * 与 DWM 材质无关：背景在应用内部，因此 Win10/Linux/Web 同样可见。
 */

export const BACKGROUND_IMAGE_STORAGE_KEY = "zcode-background-image";
export const BACKGROUND_BLUR_STORAGE_KEY = "zcode-background-blur";
/** 渲染层挂载时 documentElement 上的 class；CSS 侧与 effects-acrylic-window 共享变量块。 */
export const CUSTOM_BACKGROUND_CLASS = "effects-custom-bg";

export const DEFAULT_BACKGROUND_BLUR_PX = 16;
export const MAX_BACKGROUND_BLUR_PX = 40;
/** 降采样目标：长边不超过该值，控制 dataURL 体积（localStorage 与广播通道的载荷）。 */
const MAX_IMAGE_EDGE_PX = 2560;
const ENCODE_QUALITY = 0.85;

export function clampBackgroundBlurPx(px: number): number {
  if (!Number.isFinite(px)) {
    return DEFAULT_BACKGROUND_BLUR_PX;
  }
  return Math.min(MAX_BACKGROUND_BLUR_PX, Math.max(0, Math.round(px)));
}

export function readStoredBackgroundImage(): string | null {
  if (typeof window === "undefined" || typeof localStorage === "undefined") {
    return null;
  }
  const raw = localStorage.getItem(BACKGROUND_IMAGE_STORAGE_KEY);
  return raw && raw.startsWith("data:image/") ? raw : null;
}

export function readStoredBackgroundBlurPx(): number {
  if (typeof window === "undefined" || typeof localStorage === "undefined") {
    return DEFAULT_BACKGROUND_BLUR_PX;
  }
  const raw = localStorage.getItem(BACKGROUND_BLUR_STORAGE_KEY);
  if (raw === null || raw.trim() === "") {
    return DEFAULT_BACKGROUND_BLUR_PX;
  }
  return clampBackgroundBlurPx(Number(raw));
}

/** reduced-transparency 用户偏好下不启用半透明背景（与界面效果同一无障碍策略）。 */
function prefersReducedTransparency(): boolean {
  return (
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-transparency: reduce)").matches
  );
}

export function applyCustomBackground(image: string | null): void {
  const enabled = image !== null && !prefersReducedTransparency();
  document.documentElement.classList.toggle(CUSTOM_BACKGROUND_CLASS, enabled);
}

/**
 * 读文件 → 降采样 → 压缩为 dataURL。原图过大直接存 localStorage 会爆（约 5MB 上限），
 * 降采样后通常落在数百 KB，广播通道也可承受。解码失败抛错由调用方提示。
 */
export async function fileToBackgroundDataUrl(file: File): Promise<string> {
  const objectUrl = URL.createObjectURL(file);
  try {
    const image = await new Promise<HTMLImageElement>((resolve, reject) => {
      const element = new Image();
      element.onload = () => resolve(element);
      element.onerror = () => reject(new Error("图片解码失败"));
      element.src = objectUrl;
    });
    const scale = Math.min(1, MAX_IMAGE_EDGE_PX / Math.max(image.width, image.height));
    const canvas = document.createElement("canvas");
    canvas.width = Math.max(1, Math.round(image.width * scale));
    canvas.height = Math.max(1, Math.round(image.height * scale));
    const context = canvas.getContext("2d");
    if (!context) {
      throw new Error("画布初始化失败");
    }
    context.drawImage(image, 0, 0, canvas.width, canvas.height);
    // PNG 截图带透明通道时 webp 保留更好；照片类 jpeg 更小。统一 webp 兼顾两者。
    const dataUrl = canvas.toDataURL("image/webp", ENCODE_QUALITY);
    if (dataUrl.length < 16) {
      throw new Error("图片编码失败");
    }
    return dataUrl;
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}
