# 0xSY-Agent 项目容器环境基础镜像（oxsy-agent/project-env）
#
# 构建（完整镜像，含渗透工具）：
#   docker build -t oxsy-agent/project-env docker/project-env
# 只构建基础工具版本（不安装渗透工具，构建更快）：
#   docker build -t oxsy-agent/project-env:base \
#     --build-arg INSTALL_PENTEST_TOOLS=false docker/project-env
# 指定容器内默认用户的 UID/GID（默认 1000）：
#   docker build -t oxsy-agent/project-env \
#     --build-arg USER_UID=$(id -u) --build-arg USER_GID=$(id -g) docker/project-env
#
# 所有下载的发布二进制与模板都会下载对应的校验值文件并校验 SHA-256，
# 校验失败时构建失败；工具版本固定，不在容器启动时联网更新。

FROM debian:bookworm

ARG USER_UID=1000
ARG USER_GID=1000
ARG INSTALL_PENTEST_TOOLS=true

# 固定的工具版本（修改版本时同步检查校验值文件 URL 与资产文件名格式）。
ARG NUCLEI_VERSION=3.11.1
ARG HTTPX_VERSION=1.13.1
ARG NUCLEI_TEMPLATES_VERSION=10.5.5

# BuildKit 提供的目标架构（amd64 / arm64）；非 BuildKit 构建时在脚本里回退到 dpkg。
ARG TARGETARCH

ENV DEBIAN_FRONTEND=noninteractive
ENV HOME=/home/oxsy
ENV PATH=/usr/local/bin:/usr/local/sbin:/usr/local/go/bin:/usr/sbin:/usr/bin:/sbin:/bin

# 1. 基础工具（始终安装）+ 可用系统包安装的渗透工具（受 INSTALL_PENTEST_TOOLS 控制）。
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        bash \
        git \
        curl \
        wget \
        python3 \
        python3-pip \
        python3-venv \
        pipx \
        jq \
        unzip \
        ca-certificates \
        procps \
        net-tools \
        dnsutils \
        openssh-client; \
    case "${INSTALL_PENTEST_TOOLS}" in \
        true|True|TRUE|1|yes|YES|on|ON) \
            apt-get install -y --no-install-recommends \
                nmap \
                ffuf \
                sqlmap \
                whatweb \
                dirsearch; \
            ;; \
    esac; \
    rm -rf /var/lib/apt/lists/*

# 2. 创建非 root 默认用户（UID/GID 由构建参数决定）与 /workspace。
RUN set -eux; \
    if ! getent group "${USER_GID}" >/dev/null; then \
        groupadd --gid "${USER_GID}" oxsy; \
    fi; \
    if ! getent passwd oxsy >/dev/null; then \
        useradd --uid "${USER_UID}" --gid "${USER_GID}" --create-home --shell /bin/bash oxsy; \
    fi; \
    install -d -o "${USER_UID}" -g "${USER_GID}" -m 0755 /workspace; \
    chown -R "${USER_UID}:${USER_GID}" /home/oxsy

# 3a. 官方发布二进制：nuclei（固定版本 zip + checksums 文件，强制 SHA-256 校验）。
RUN set -eux; \
    case "${INSTALL_PENTEST_TOOLS}" in \
        true|True|TRUE|1|yes|YES|on|ON) \
            arch="${TARGETARCH:-$(dpkg --print-architecture)}"; \
            tmp="$(mktemp -d)"; \
            trap 'rm -rf "$tmp"' EXIT; \
            nuclei_zip="nuclei_${NUCLEI_VERSION}_linux_${arch}.zip"; \
            curl -fsSL --retry 10 --retry-delay 3 --retry-all-errors --connect-timeout 60 \
                -o "$tmp/nuclei_checksums.txt" \
                "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_checksums.txt"; \
            curl -fsSL --retry 10 --retry-delay 3 --retry-all-errors --connect-timeout 60 \
                -o "$tmp/${nuclei_zip}" \
                "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/${nuclei_zip}"; \
            (cd "$tmp" && grep " ${nuclei_zip}$" nuclei_checksums.txt | sha256sum -c -); \
            mkdir -p "$tmp/nuclei-out"; \
            unzip -q -o "$tmp/${nuclei_zip}" -d "$tmp/nuclei-out"; \
            nuclei_bin="$(find "$tmp/nuclei-out" -type f -name nuclei | head -n 1)"; \
            test -n "${nuclei_bin}"; \
            install -m 0755 "${nuclei_bin}" /usr/local/bin/nuclei; \
            ;; \
    esac

# 3b. 官方发布二进制：httpx（固定版本 zip + checksums 文件，强制 SHA-256 校验）。
RUN set -eux; \
    case "${INSTALL_PENTEST_TOOLS}" in \
        true|True|TRUE|1|yes|YES|on|ON) \
            arch="${TARGETARCH:-$(dpkg --print-architecture)}"; \
            tmp="$(mktemp -d)"; \
            trap 'rm -rf "$tmp"' EXIT; \
            httpx_zip="httpx_${HTTPX_VERSION}_linux_${arch}.zip"; \
            curl -fsSL --retry 10 --retry-delay 3 --retry-all-errors --connect-timeout 60 \
                -o "$tmp/httpx_checksums.txt" \
                "https://github.com/projectdiscovery/httpx/releases/download/v${HTTPX_VERSION}/httpx_${HTTPX_VERSION}_checksums.txt"; \
            curl -fsSL --retry 10 --retry-delay 3 --retry-all-errors --connect-timeout 60 \
                -o "$tmp/${httpx_zip}" \
                "https://github.com/projectdiscovery/httpx/releases/download/v${HTTPX_VERSION}/${httpx_zip}"; \
            (cd "$tmp" && grep " ${httpx_zip}$" httpx_checksums.txt | sha256sum -c -); \
            mkdir -p "$tmp/httpx-out"; \
            unzip -q -o "$tmp/${httpx_zip}" -d "$tmp/httpx-out"; \
            httpx_bin="$(find "$tmp/httpx-out" -type f -name httpx | head -n 1)"; \
            test -n "${httpx_bin}"; \
            install -m 0755 "${httpx_bin}" /usr/local/bin/httpx; \
            ;; \
    esac

# 3c. nuclei 模板：固定 tag 的归档 + release checksums 文件，校验后解压到默认模板目录
#     /home/oxsy/nuclei-templates；容器启动时不联网更新模板。
RUN set -eux; \
    case "${INSTALL_PENTEST_TOOLS}" in \
        true|True|TRUE|1|yes|YES|on|ON) \
            tmp="$(mktemp -d)"; \
            trap 'rm -rf "$tmp"' EXIT; \
            templates_tar="nuclei-templates-${NUCLEI_TEMPLATES_VERSION}.tar.gz"; \
            curl -fsSL --retry 10 --retry-delay 3 --retry-all-errors --connect-timeout 60 \
                -o "$tmp/nuclei-templates_checksums.txt" \
                "https://github.com/projectdiscovery/nuclei-templates/releases/download/v${NUCLEI_TEMPLATES_VERSION}/nuclei-templates-${NUCLEI_TEMPLATES_VERSION}_checksums.txt"; \
            curl -fsSL --retry 10 --retry-delay 3 --retry-all-errors --connect-timeout 60 \
                -o "$tmp/${templates_tar}" \
                "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${NUCLEI_TEMPLATES_VERSION}.tar.gz"; \
            (cd "$tmp" && grep " ${templates_tar}$" nuclei-templates_checksums.txt | sha256sum -c -); \
            mkdir -p "$tmp/nuclei-templates" /home/oxsy/nuclei-templates; \
            tar -xzf "$tmp/${templates_tar}" -C "$tmp/nuclei-templates" --strip-components=1; \
            cp -a "$tmp/nuclei-templates/." /home/oxsy/nuclei-templates/; \
            mkdir -p /home/oxsy/.config/nuclei; \
            printf 'disable-update-check: true\n' > /home/oxsy/.config/nuclei/config.yaml; \
            if [ -f /home/oxsy/nuclei-templates/.nuclei-ignore ]; then \
                cp /home/oxsy/nuclei-templates/.nuclei-ignore /home/oxsy/.config/nuclei/.nuclei-ignore; \
            fi; \
            chown -R "${USER_UID}:${USER_GID}" /home/oxsy/nuclei-templates /home/oxsy/.config; \
            ;; \
    esac

USER oxsy
WORKDIR /workspace

# 保持容器常驻；Agent 通过 docker exec 在容器内执行命令。
CMD ["sleep", "infinity"]
