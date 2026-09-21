/**
 * 「流量报文发给 AI」的加入对话事件（window CustomEvent）。
 *
 * 与 workspace file tree「添加到聊天」(WORKSPACE_FILE_ADD_TO_CHAT_EVENT)、代码评论、
 * 白板等同一条惯例：发起方 dispatch，ConversationComposer 内监听后追加到当前输入框，
 * 不覆盖用户已有草稿、不自动发送。
 */

export const BROWSER_TRAFFIC_ADD_TO_CHAT_EVENT = "zcode:browser-traffic-add-to-chat";

export interface BrowserTrafficAddToChatDetail {
  /** 追加到输入框的原始报文纯文本。 */
  text: string;
}

export function isBrowserTrafficAddToChatEvent(
  event: Event,
): event is CustomEvent<BrowserTrafficAddToChatDetail> {
  return event.type === BROWSER_TRAFFIC_ADD_TO_CHAT_EVENT;
}

export function dispatchBrowserTrafficAddToChat(text: string): boolean {
  if (typeof window === "undefined") {
    return false;
  }
  const event = new CustomEvent<BrowserTrafficAddToChatDetail>(BROWSER_TRAFFIC_ADD_TO_CHAT_EVENT, {
    cancelable: true,
    detail: { text },
  });
  return !window.dispatchEvent(event);
}
