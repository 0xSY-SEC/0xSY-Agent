export function formatQuotaModelDisplayName(value: string): string {
  const compact = value.replace(/\s+/g, " ").trim();
  if (/^GLM-\S+$/i.test(compact)) {
    return compact
      .split("-")
      .map((part, index) => {
        if (index === 0) {
          return "GLM";
        }
        if (/^turbo$/i.test(part)) {
          return "Turbo";
        }
        return part;
      })
      .join("-");
  }

  // 非 GLM 模型（自定义中转/第三方渠道）直接显示原始 id：
  // 此前把连字符改写为空格并逐词大写（deepseek-v4.1-flash-wb → "Deepseek V4.1 Flash Wb"），
  // 用户会误以为模型名被前端截断或篡改；额度核对需要与配置完全一致的标识符。
  return compact;
}
