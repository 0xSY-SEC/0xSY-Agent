#!/usr/bin/env bash
# 验证 oxsy-agent/project-env 基础镜像是否可用。
#
# 用法：
#   bash docker/project-env/verify.sh [镜像名]
#   bash docker/project-env/verify.sh --base-only [镜像名]
#
# 脚本会启动一个临时容器，逐个运行工具的版本命令，检查默认用户不是 root、
# 工作目录为 /workspace，并在退出时删除临时容器。任何工具找不到命令或版本命令
# 失败都会判定失败并输出工具名。
set -uo pipefail

IMAGE="${IMAGE:-oxsy-agent/project-env}"
MODE="full"
if [[ "${1:-}" == "--base-only" ]]; then
    MODE="base"
    shift
fi
if [[ $# -gt 0 ]]; then
    IMAGE="$1"
fi

if ! command -v docker >/dev/null 2>&1; then
    echo "FAIL: docker command not found" >&2
    exit 1
fi

CONTAINER_NAME="oxsy-project-env-verify-$$"
CID="$(docker run -d --rm --name "$CONTAINER_NAME" "$IMAGE" sleep infinity 2>/dev/null)" || {
    echo "FAIL: cannot start a temporary container from image '$IMAGE'" >&2
    exit 1
}

cleanup() {
    docker rm -f "$CID" >/dev/null 2>&1 || true
}
trap cleanup EXIT

failures=0
fail() {
    echo "FAIL: $*" >&2
    failures=$((failures + 1))
}

check_tool() {
    local label="$1"
    local cmd="$2"
    local out rc
    out="$(docker exec "$CID" bash -lc "$cmd" 2>&1)"
    rc=$?
    if [[ $rc -eq 127 ]] || grep -qiE 'command not found|executable file not found|no such file or directory' <<<"$out"; then
        fail "工具 $label 找不到命令（命令：$cmd）"
        return
    fi
    if [[ $rc -ne 0 ]]; then
        fail "工具 $label 版本命令失败（退出码 $rc，命令：$cmd）：$(head -n 1 <<<"$out")"
        return
    fi
    summary="$(awk 'NF {print; exit}' <<<"$out")"
    echo "ok  $label: ${summary:-ok}"
}

# 基础工具。
BASE_TOOLS=(
    "bash|bash --version"
    "git|git --version"
    "curl|curl --version"
    "wget|wget --version"
    "python3|python3 --version"
    "pip|python3 -m pip --version"
    "venv|python3 -c 'import venv; print(\"venv available\")'"
    "pipx|pipx --version"
    "jq|jq --version"
    "unzip|unzip -v"
    "ssh|ssh -V"
    "ps|ps --version"
    "netstat|netstat --version"
    "dig|dig -v"
)

# 渗透工具。
PENTEST_TOOLS=(
    "nmap|nmap --version"
    "ffuf|ffuf -V"
    "sqlmap|sqlmap --version"
    "nuclei|nuclei -version"
    "httpx|httpx -version 2>&1 | grep -i 'Current Version'"
    "dirsearch|dirsearch --version"
    "whatweb|whatweb --version"
)

for entry in "${BASE_TOOLS[@]}"; do
    check_tool "${entry%%|*}" "${entry#*|}"
done

if [[ "$MODE" == "full" ]]; then
    for entry in "${PENTEST_TOOLS[@]}"; do
        check_tool "${entry%%|*}" "${entry#*|}"
    done

    if docker exec "$CID" bash -lc 'test -d /home/oxsy/nuclei-templates && find /home/oxsy/nuclei-templates -type f -name "*.yaml" -print -quit | grep -q .'; then
        template_count="$(docker exec "$CID" bash -lc 'find /home/oxsy/nuclei-templates -type f -name "*.yaml" | wc -l')"
        echo "ok  nuclei-templates: $template_count yaml templates under /home/oxsy/nuclei-templates"
    else
        fail "nuclei 默认模板目录 /home/oxsy/nuclei-templates 为空或不存在"
    fi
else
    # 基础工具版本不检查渗透工具；额外确认渗透工具确实未安装。
    for entry in "${PENTEST_TOOLS[@]}"; do
        tool="${entry%%|*}"
        if docker exec "$CID" bash -lc "command -v $tool >/dev/null 2>&1"; then
            fail "基础工具版本不应包含渗透工具 $tool"
        fi
    done
fi

# 默认用户不是 root。
uid="$(docker exec "$CID" id -u 2>/dev/null || true)"
if [[ -z "$uid" ]]; then
    fail "无法读取容器默认用户 UID"
elif [[ "$uid" == "0" ]]; then
    fail "容器默认用户是 root（UID 0），应使用非 root 用户"
else
    user="$(docker exec "$CID" id -un 2>/dev/null || true)"
    group="$(docker exec "$CID" id -gn 2>/dev/null || true)"
    echo "ok  default user: ${user:-?} (uid=$uid, gid=$(docker exec "$CID" id -g 2>/dev/null || true), group=${group:-?})"
fi

# 工作目录为 /workspace。
workdir="$(docker exec "$CID" pwd 2>/dev/null || true)"
if [[ "$workdir" == "/workspace" ]]; then
    echo "ok  workdir: $workdir"
else
    fail "容器默认工作目录应为 /workspace，实际为: ${workdir:-<empty>}"
fi
if ! docker exec "$CID" test -d /workspace; then
    fail "/workspace 目录不存在"
fi

if [[ $failures -gt 0 ]]; then
    echo "FAILED: $failures 项检查未通过（镜像：$IMAGE）" >&2
    exit 1
fi
echo "PASS: 镜像 $IMAGE 检查通过（模式：$MODE）"
