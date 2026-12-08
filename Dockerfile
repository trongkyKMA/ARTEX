# syntax=docker/dockerfile:1
#
# 运行镜像（不在镜像里编译）：只装常用工具，放入**预编译好的 Linux 单二进制**。
# 二进制由 CI 的 binaries job 交叉编译（纯 Go、无 QEMU），按目标架构放在
# 构建上下文的 dist/<TARGETARCH>/artex。这样多架构构建时 arm64 只需模拟 apt 层，
# 不再模拟 Next/Go 编译，速度快得多。
#
# 本地手动构建镜像时，先自行准备二进制：
#   cd web && npm run build:static && cd ..
#   cp -r web/out server/webui/dist
#   CGO_ENABLED=0 GOARCH=amd64 go build -tags embedui -o dist/amd64/artex ./cmd/artex
#   docker build -t artex:local .
FROM python:3.12-slim-bookworm
ARG TARGETARCH
# 常用工具：ripgrep / curl / vim，加一批 recon 常备件（按需增删）。
# Node 从 NodeSource 装 20.x：bookworm 自带的 apt nodejs 是 18，Playwright 要求 >=20。
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
    && curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*
# 预装 Playwright MCP 与 CLI（全局），运行时不再 npx 联网下载。
# @playwright/mcp：browser MCP 直接 `npx @playwright/mcp`（已全局装好，无需 -y/@latest）。
# @playwright/cli：提供 playwright-cli，装完顺带 --help 验证可执行。
# 再装 playwright（提供浏览器管理），装完用 --with-deps 预置 chromium 及其系统依赖，
# 这样容器内 MCP/CLI 首次启动即可用，不再联网下载浏览器。
# Browsers go to a shared path (not /root/.cache) so agent processes, which run
# as unprivileged uids (see docker/artex-exec), can launch them.
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
RUN npm install -g @playwright/mcp@latest @playwright/cli@latest playwright@latest \
    && playwright-cli --help \
    && playwright install --with-deps chromium \
    && playwright-cli install-browser chromium \
    && chmod -R a+rX /ms-playwright \
    && rm -rf /var/lib/apt/lists/*
# playwright-cli bundles its own playwright-core, whose Chromium revision can differ
# from the global `playwright` package, and it defaults to the Google Chrome
# channel (/opt/google/chrome, not installed). `install-browser chromium` above
# fetches the revision the CLI expects; this makes it the CLI's default browser so
# `playwright-cli open <url>` works without extra flags.
ENV PLAYWRIGHT_MCP_BROWSER=chromium
# Skills that drive Chromium directly via puppeteer-core (e.g. api-recon's
# runtime_harvest.js) default to /usr/bin/chromium. Point it at the Chromium that
# Playwright downloaded above so they work without extra configuration.
RUN CHROME="$(ls -d /ms-playwright/chromium-*/chrome-linux*/chrome | sort -V | tail -1)" \
    && test -x "$CHROME" \
    && ln -sf "$CHROME" /usr/bin/chromium \
    && /usr/bin/chromium --version
ENV CHROMIUM=/usr/bin/chromium
# Exec sandbox (GHSA-9fqx-7xv3-gj58 class): the server runs as root, but every
# shell / script / stdio MCP server the agents start goes through artex-exec and
# runs as an unprivileged per-task uid. The bash shim is first on PATH because the
# agent SDK starts shells as plain "bash". Set ARTEX_EXEC_SANDBOX=off to disable.
COPY docker/artex-exec /usr/local/bin/artex-exec
COPY docker/bash-shim /usr/local/lib/artex/shim/bash
RUN chmod 755 /usr/local/bin/artex-exec /usr/local/lib/artex/shim/bash \
    && command -v setpriv
ENV PATH=/usr/local/lib/artex/shim:$PATH
WORKDIR /app
# 预编译好的对应架构二进制（dist/amd64/artex 或 dist/arm64/artex）
COPY dist/${TARGETARCH}/artex /app/artex
# 守护启动脚本：进程退出后按退出码决定是否重新拉起，页面一键更新靠它完成换装。
# 它同时负责把 SIGTERM 转发给 artex —— docker stop 只把信号发给 PID 1，
# 不转发的话 artex 收不到、做不了优雅关闭，10 秒后被 SIGKILL 硬杀。
COPY start.sh /app/start.sh
RUN chmod 755 /app/artex /app/start.sh
COPY skills/ /app/skills/
# data/（SQLite + jwt.key）持久化点
VOLUME ["/app/data"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
