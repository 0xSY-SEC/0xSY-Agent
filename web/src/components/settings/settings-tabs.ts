// Pure tab-switch guard for the Settings page (kept framework-free for unit tests).

export type SettingsTab = "general" | "env";

export const UNSAVED_CONFIG_TAB_SWITCH_MESSAGE =
  "当前有未保存的配置更改，切换到「项目环境」将丢弃这些更改。确定继续吗？";

/**
 * Decide whether a Settings tab switch is allowed. Leaving 通用设置 with unsaved ConfigForm
 * edits requires an explicit confirmation so the draft is never discarded silently.
 */
export function confirmSettingsTabSwitch(
  currentTab: SettingsTab,
  nextTab: SettingsTab,
  formDirty: boolean,
  confirm: (message: string) => boolean,
): boolean {
  if (nextTab === currentTab) return true;
  if (currentTab === "general" && formDirty) return confirm(UNSAVED_CONFIG_TAB_SWITCH_MESSAGE);
  return true;
}
