import { useRef, useState } from "react";
import { Image as ImageIcon, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button.js";
import { fileToBackgroundDataUrl } from "@/lib/customBackground.js";
import { useZCodeStore } from "@/store/StoreProvider.js";
import { useZCodeIntl } from "@/i18n/IntlProvider.js";
import { logger } from "@/logger.js";

/** 外观设置的背景图选择/清除控件：选图后经 canvas 降采样再入 store（见 lib/customBackground.ts）。 */
export function BackgroundImageControl() {
  const { intl } = useZCodeIntl();
  const inputRef = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const backgroundImage = useZCodeStore((s) => s.backgroundImage);
  const setBackgroundImage = useZCodeStore((s) => s.setBackgroundImage);

  return (
    <div className="flex w-[260px] min-w-0 items-center justify-end gap-2">
      <input
        ref={inputRef}
        type="file"
        accept="image/*"
        className="hidden"
        onChange={async (event) => {
          const file = event.currentTarget.files?.[0];
          // 允许连续选择同一张图：先清空 value 再异步处理。
          event.currentTarget.value = "";
          if (!file) {
            return;
          }
          setBusy(true);
          try {
            setBackgroundImage(await fileToBackgroundDataUrl(file));
          } catch (error) {
            logger.warn("[settings] 背景图读取失败", { error });
          } finally {
            setBusy(false);
          }
        }}
      />
      <Button
        variant="outline"
        size="sm"
        className="text-ui-base"
        disabled={busy}
        onClick={() => inputRef.current?.click()}
      >
        <ImageIcon className="size-3.5" />
        <span className="min-w-0 truncate">
          {busy
            ? intl.formatMessage({ id: "settings.backgroundImage.processing" })
            : intl.formatMessage({ id: "settings.backgroundImage.choose" })}
        </span>
      </Button>
      {backgroundImage ? (
        <Button
          variant="ghost"
          size="sm"
          className="text-ui-base"
          onClick={() => setBackgroundImage(null)}
        >
          <Trash2 className="size-3.5" />
          {intl.formatMessage({ id: "settings.backgroundImage.clear" })}
        </Button>
      ) : null}
    </div>
  );
}
