import { cn } from "@/components/lib/utils.js";

/**
 * EMonkey Agent 品牌 mark：几何猴脸。
 * 单色分层（currentColor + 透明度）适配任意主题底色；彩色版见 scripts/brand/emonkey-mark.svg。
 */
function EMonkeyMark({ className }: { className?: string }) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 1024 1024"
      fill="none"
      className={cn("shrink-0 text-current", className)}
      aria-hidden="true"
      focusable="false"
    >
      {/* 耳朵 */}
      <circle cx="268" cy="502" r="118" fill="currentColor" />
      <circle cx="756" cy="502" r="118" fill="currentColor" />
      <circle cx="268" cy="502" r="60" fill="currentColor" opacity="0.55" />
      <circle cx="756" cy="502" r="60" fill="currentColor" opacity="0.55" />
      {/* 头 + 发旋 */}
      <circle cx="512" cy="512" r="264" fill="currentColor" />
      <path d="M438 276 Q512 220 586 276 Q550 262 512 282 Q474 262 438 276Z" fill="currentColor" opacity="0.55" />
      {/* 脸部浅色区（用低透明度表现层次） */}
      <g fill="currentColor" opacity="0.16">
        <circle cx="438" cy="474" r="104" />
        <circle cx="586" cy="474" r="104" />
        <ellipse cx="512" cy="598" rx="168" ry="126" />
      </g>
      {/* 五官 */}
      <circle cx="438" cy="472" r="26" fill="currentColor" />
      <circle cx="586" cy="472" r="26" fill="currentColor" />
      <ellipse cx="480" cy="568" rx="11" ry="16" fill="currentColor" />
      <ellipse cx="544" cy="568" rx="11" ry="16" fill="currentColor" />
      <path
        d="M428 622 Q512 680 596 622"
        stroke="currentColor"
        strokeWidth="20"
        strokeLinecap="round"
        fill="none"
      />
    </svg>
  );
}

export function EMonkeyAboutLogo({ className }: { className?: string }) {
  return <EMonkeyMark className={className} />;
}

export function EMonkeyWordmarkLogo({ className }: { className?: string }) {
  return (
    <svg
      width="244"
      height="54"
      viewBox="0 0 244 54"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={cn("shrink-0 text-current", className)}
      aria-hidden="true"
      focusable="false"
    >
      <g transform="translate(4,4) scale(0.04296875)">
        <EMonkeyMarkPaths />
      </g>
      <text
        x="56"
        y="38"
        font-size="34"
        font-weight="700"
        font-family="system-ui, -apple-system, sans-serif"
        fill="currentColor"
      >
        EMonkey
      </text>
    </svg>
  );
}

/** Wordmark 内嵌用：同 EMonkeyMark 的图形（React 组合无法跨 SVG 复用组件，抽成片段）。 */
function EMonkeyMarkPaths() {
  return (
    <>
      <circle cx="268" cy="502" r="118" fill="currentColor" />
      <circle cx="756" cy="502" r="118" fill="currentColor" />
      <circle cx="268" cy="502" r="60" fill="currentColor" opacity="0.55" />
      <circle cx="756" cy="502" r="60" fill="currentColor" opacity="0.55" />
      <circle cx="512" cy="512" r="264" fill="currentColor" />
      <path d="M438 276 Q512 220 586 276 Q550 262 512 282 Q474 262 438 276Z" fill="currentColor" opacity="0.55" />
      <g fill="currentColor" opacity="0.16">
        <circle cx="438" cy="474" r="104" />
        <circle cx="586" cy="474" r="104" />
        <ellipse cx="512" cy="598" rx="168" ry="126" />
      </g>
      <circle cx="438" cy="472" r="26" fill="currentColor" />
      <circle cx="586" cy="472" r="26" fill="currentColor" />
      <ellipse cx="480" cy="568" rx="11" ry="16" fill="currentColor" />
      <ellipse cx="544" cy="568" rx="11" ry="16" fill="currentColor" />
      <path d="M428 622 Q512 680 596 622" stroke="currentColor" strokeWidth="20" strokeLinecap="round" fill="none" />
    </>
  );
}
