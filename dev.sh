#!/bin/bash
# =============================================================================
# ZCode-main 二开一键脚本（Git Bash 下运行）
#
# 用法：
#   ./dev.sh            # 默认：编译 + 启动桌面版（隔离环境）
#   ./dev.sh build      # 只做全量编译（pnpm build）
#   ./dev.sh start      # 只启动（杀旧 dev 实例后启动，需已编译）
#   ./dev.sh check      # typecheck + lint
#   ./dev.sh fresh      # 清空开发数据目录后启动（重置成全新状态）
#   ./dev.sh stop       # 只停当前 dev 实例（不碰正式版 ZCode.exe）
#
# 环境要点（改动前先读 开发必读.md §7）：
#   - pnpm 走 .pnpm-shim（10.33.2，绝对路径写死，勿改回 %LOCALAPPDATA%）
#   - COREPACK_HOME 显式指向真实缓存，否则 turbo 子任务拼出幽灵路径
#   - Electron 二进制走 npmmirror 镜像；npm 包走 10808 代理
#   - ZCODE_DESKTOP_HOME_DIR + ZCODE_DATA_BASE_DIR 双变量隔离，
#     少一个就会污染正式版 ~/.zcode
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# 2026-09-21 仓库根上移：.pnpm-shim / .zcode-dev-home 与仓库同在 SCRIPT_DIR；
# 兼容旧布局（三件套在仓库上一级）做探测。
if [[ -d "$SCRIPT_DIR/.pnpm-shim" ]]; then
  ENV_ROOT="$SCRIPT_DIR"
else
  ENV_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
fi
DEV_HOME="$ENV_ROOT/.zcode-dev-home"

# ---------- 环境固化的核心：全部在此设置，不依赖外部 shell ----------
export PATH="$ENV_ROOT/.pnpm-shim:$PATH"
export COREPACK_HOME="C:\\Users\\EMonkey\\AppData\\Local\\node\\corepack"
export COREPACK_ENABLE_DOWNLOAD_PROMPT=0
export ELECTRON_MIRROR="https://npmmirror.com/mirrors/electron/"
export HTTP_PROXY="http://127.0.0.1:10808"
export HTTPS_PROXY="http://127.0.0.1:10808"
export NO_PROXY="localhost,127.0.0.1,npmmirror.com,.npmmirror.com"
export ZCODE_DESKTOP_HOME_DIR="$DEV_HOME"
export ZCODE_DATA_BASE_DIR="$DEV_HOME"

# ---------- 前置检查 ----------
preflight() {
  local node_ver pnpm_ver
  node_ver="$(node -v)"
  if [[ "${node_ver#v}" < "24." ]]; then
    echo "[错误] 需要 Node >= 24（mise.toml 锁 24.14.0），当前 $node_ver" >&2
    exit 1
  fi
  pnpm_ver="$(pnpm -v)"
  if [[ "$pnpm_ver" != "10.33.2" ]]; then
    echo "[错误] pnpm 应为 10.33.2（经 .pnpm-shim 解析），当前 $pnpm_ver" >&2
    echo "       检查 $ENV_ROOT/.pnpm-shim/ 是否存在且指向 corepack 缓存" >&2
    exit 1
  fi
  if [[ ! -d "$SCRIPT_DIR/node_modules" ]]; then
    echo "[错误] 尚未安装依赖，先执行一次：bash dev.sh bootstrap" >&2
    exit 1
  fi
  echo "[环境] Node $node_ver / pnpm $pnpm_ver / 开发数据目录 $DEV_HOME"
}

# ---------- 杀旧 dev 实例：只杀「命令行含本仓库路径」的 dev 进程，绝不误伤正式版 ----------
# 2026-09-21 仓库根上移：旧过滤条件 *ZCode-main* 匹配不到新路径（进程命令行里是
# 0xSY-AI Agent），导致旧实例杀不掉、vite 端口 5174 被占。改为同时匹配新旧两种布局。
# 强杀 electron 后 vite/tsup 会变孤儿继续占 5174，node 侧也要一起清。
kill_old_dev() {
  local killed
  killed="$(powershell -NoProfile -Command "
    Get-CimInstance Win32_Process |
    Where-Object {
      (\$_.Name -eq 'electron.exe' -and (\$_.CommandLine -like '*ZCode-main*' -or \$_.CommandLine -like '*0xSY-AI Agent*electron*')) -or
      (\$_.Name -eq 'node.exe' -and \$_.CommandLine -like '*0xSY-AI Agent*' -and
        (\$_.CommandLine -like '*vite*' -or \$_.CommandLine -like '*tsup*' -or \$_.CommandLine -like '*dev.mjs*'))
    } |
    ForEach-Object { Stop-Process -Id \$_.ProcessId -Force -ErrorAction SilentlyContinue; \$_.ProcessId }
  " 2>/dev/null || true)"
  if [[ -n "${killed//[^0-9]/}" ]]; then
    echo "[清理] 已停止旧 dev 实例 (PID: $(echo "$killed" | tr -d '\r' | tr '\n' ' '))"
    sleep 2
  else
    echo "[清理] 没有发现运行中的 dev 实例"
  fi
}

cmd_bootstrap() {
  echo "==> 首次初始化（安装依赖 + 构建，耗时较长）"
  pnpm bootstrap
}

cmd_build() {
  preflight
  echo "==> 全量编译（turbo 有缓存，改动少时很快）"
  pnpm build
  echo "==> 编译完成"
}

cmd_check() {
  preflight
  echo "==> typecheck"
  pnpm typecheck
  echo "==> lint（存量警告不阻塞，只看 error）"
  pnpm lint || true
}

cmd_start() {
  preflight
  kill_old_dev
  echo "==> 启动 dev:desktop（隔离环境，Ctrl+C 停止）"
  cd "$SCRIPT_DIR"
  pnpm dev:desktop
}

cmd_stop() {
  kill_old_dev
}

cmd_fresh() {
  echo "==> 清空开发数据目录：$DEV_HOME"
  rm -rf "$DEV_HOME"
  cmd_start
}

cd "$SCRIPT_DIR"
case "${1:-run}" in
  bootstrap) cmd_bootstrap ;;
  build)     cmd_build ;;
  check)     cmd_check ;;
  start)     cmd_start ;;
  stop)      cmd_stop ;;
  fresh)     cmd_fresh ;;
  run|"")    cmd_build; cmd_start ;;
  *)
    echo "用法: ./dev.sh [build|start|stop|fresh|check|bootstrap]" >&2
    exit 1
    ;;
esac
