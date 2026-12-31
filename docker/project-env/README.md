# 项目环境基础镜像（oxsy-agent/project-env）

平台为启用独立环境的项目创建容器时使用本目录的 `Dockerfile` 构建的镜像。容器以非 root 用户运行，默认工作目录为 `/workspace`，主进程为 `sleep infinity`，Agent 的命令通过 `docker exec` 在容器内执行。

## 镜像内容与版本

基础系统：`debian:bookworm`（linux/amd64；arm64 会自动选用对应架构的发布二进制）。

### 基础工具（始终安装）

| 工具 | 版本（构建时 Debian bookworm 仓库版本） | 安装方式 |
|---|---|---|
| bash | Debian bookworm 系统包 | `apt` |
| git | Debian bookworm 系统包 | `apt` |
| curl | Debian bookworm 系统包 | `apt` |
| wget | Debian bookworm 系统包 | `apt` |
| python3 / python3-pip / python3-venv | Python 3.11（`3.11.2-1+b1`） | `apt` |
| pipx | `1.1.0-1` | `apt` |
| jq | `1.6-2.1+deb12u3` | `apt` |
| unzip | `6.0-28+deb12u1` | `apt` |
| ca-certificates | Debian bookworm 系统包 | `apt` |
| procps | `2:4.0.2-3` | `apt` |
| net-tools | `2.10-0.1+deb12u2` | `apt` |
| dnsutils | `1:9.18.49-1~deb12u3` | `apt` |
| openssh-client | `1:9.2p1-2+deb12u10` | `apt` |

### 渗透工具（由构建参数 `INSTALL_PENTEST_TOOLS` 控制，默认安装）

| 工具 | 固定版本 | 安装方式 | 说明 |
|---|---|---|---|
| nmap | `7.93+dfsg1-1` | `apt`（系统包） | Debian bookworm 仓库包 |
| ffuf | `1.1.0-1+b8` | `apt`（系统包） | Debian bookworm 仓库包 |
| sqlmap | `1.7.2-1` | `apt`（系统包） | Debian bookworm 仓库包 |
| whatweb | `0.5.5-1` | `apt`（系统包） | Debian bookworm 仓库包 |
| dirsearch | `0.4.2+ds-3` | `apt`（系统包） | Debian bookworm 仓库包 |
| nuclei | `v3.11.1` | 官方 GitHub release 二进制 | 下载 `nuclei_3.11.1_linux_<arch>.zip` 与 `nuclei_3.11.1_checksums.txt`，用 `sha256sum -c` 校验后安装到 `/usr/local/bin/nuclei` |
| httpx | `v1.13.1` | 官方 GitHub release 二进制 | 下载 `httpx_1.13.1_linux_<arch>.zip` 与 `httpx_1.13.1_checksums.txt`，用 `sha256sum -c` 校验后安装到 `/usr/local/bin/httpx` |
| nuclei-templates | `v10.5.5` | 官方固定 tag 源码归档 | 下载 `v10.5.5` 归档与 `nuclei-templates-10.5.5_checksums.txt`，校验后解压到默认模板目录 `/home/oxsy/nuclei-templates`；并在 `/home/oxsy/.config/nuclei/config.yaml` 写入 `disable-update-check: true`，容器启动与运行时均不联网更新模板 |

安装方式的优先级：系统包管理器（`apt`）优先；其次使用官方发布的二进制文件（同时下载校验值文件并强制校验，校验失败构建失败）；最后才使用 `pip`/`pipx` 或固定版本的 `go install`。本镜像的渗透工具都可以用前两种方式安装，因此没有使用 `pip`/`go install`。

默认用户与目录：镜像以构建参数 `USER_UID`（默认 `1000`）和 `USER_GID`（默认 `1000`）创建的用户 `oxsy` 为默认用户；`/home/oxsy` 与 `/workspace` 均归属该用户，模板位于 `/home/oxsy/nuclei-templates`。

## 构建

在仓库根目录执行（镜像构建需要联网下载 Debian 包、nuclei/httpx 二进制与 nuclei-templates）：

```bash
docker build -t oxsy-agent/project-env docker/project-env
```

### 只构建基础工具版本

不安装渗透工具（nmap/ffuf/sqlmap/whatweb/dirsearch/nuclei/httpx 与模板），构建更快，适合测试：

```bash
docker build -t oxsy-agent/project-env:base \
  --build-arg INSTALL_PENTEST_TOOLS=false docker/project-env
```

### 指定容器内默认用户的 UID/GID

默认均为 `1000`。在 WSL 中建议与当前用户一致，使挂载的 `/workspace` 归属一致：

```bash
docker build -t oxsy-agent/project-env \
  --build-arg USER_UID="$(id -u)" \
  --build-arg USER_GID="$(id -g)" \
  docker/project-env
```

## 修改工具列表后重新构建

- 只增减系统包安装的工具：编辑 `Dockerfile` 中基础工具 `apt-get install` 列表或渗透工具 `case ... apt-get install` 列表，然后重新执行 `docker build -t oxsy-agent/project-env docker/project-env`（或加 `--no-cache` 强制重建）。
- 升级官方发布二进制或模板：修改 `Dockerfile` 里的 `ARG NUCLEI_VERSION`、`ARG HTTPX_VERSION`、`ARG NUCLEI_TEMPLATES_VERSION`；校验值文件按 `v<版本>` 的 release 地址下载，文件内包含对应资产名。版本不存在或校验失败会导致构建失败，这是预期行为。
- 新增官方发布二进制工具：下载发布压缩包与对应 `checksums` 文件，用 `sha256sum -c` 校验通过后再安装到 `/usr/local/bin`，不要跳过校验。
- 如需使用 `pip`/`pipx` 或 `go install`：固定版本（如 `pipx install tool==x.y.z`、`go install module@vX.Y.Z`），并在本 README 的工具表中补充版本与安装方式。

## 本地验证

构建完成后运行验证脚本（在 WSL / 有 Docker 的环境里）：

```bash
bash docker/project-env/verify.sh
# 指定镜像名：
bash docker/project-env/verify.sh oxsy-agent/project-env
# 验证只装基础工具的版本：
bash docker/project-env/verify.sh --base-only oxsy-agent/project-env:base
```

`verify.sh` 会启动一个临时容器，逐个运行工具版本命令（找不到命令或版本命令失败会指出具体工具），检查默认用户不是 root、工作目录为 `/workspace`、模板目录存在，并在结束时删除临时容器（包括失败时）。

也可以手动启动容器逐个检查：

```bash
docker run --rm -it oxsy-agent/project-env bash
# 在容器内：
pwd                      # /workspace
id                       # uid=1000(oxsy) 等非 root
bash --version
git --version
curl --version
wget --version
python3 --version
python3 -m pip --version
pipx --version
jq --version
unzip -v
ssh -V
ps --version
netstat --version
dig -v
nmap --version
ffuf -V
sqlmap --version
nuclei -version
httpx -version
dirsearch --version
whatweb --version
nuclei -tl | head    # 列出 /home/oxsy/nuclei-templates 下的本地模板（不联网更新）
```

> 注意：`nuclei` 首次运行不会自动联网更新模板；模板在构建时固定在 `/home/oxsy/nuclei-templates`。
