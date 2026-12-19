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

# ---------------------------------------------------------------------------
# Recon toolbox: ProjectDiscovery release binaries, pinned and verified.
# Download-only stage, so it runs on the build platform (no QEMU for arm64).
# Every archive must (1) be listed with a matching hash in the release's published
# <project>_<ver>_checksums.txt and (2) match the hash pinned in recon-tools.sha256
# below. To bump a tool: change its *_VERSION, rebuild once and copy the new lines
# for linux_amd64 + linux_arm64 from that release's checksums file into the pin list.
# massdns/puredns are not included: massdns publishes no release binaries and
# puredns publishes no checksums file.
# ---------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM debian:bookworm-slim AS recon-tools
ARG TARGETARCH
ARG SUBFINDER_VERSION=2.17.0
ARG DNSX_VERSION=1.3.1
ARG HTTPX_VERSION=1.13.1
ARG NAABU_VERSION=2.8.0
ARG NUCLEI_VERSION=3.11.1
ARG TLSX_VERSION=1.5.0
ARG KATANA_VERSION=1.9.0
ARG ALTERX_VERSION=0.1.0
ARG INTERACTSH_VERSION=1.4.1
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl unzip \
    && rm -rf /var/lib/apt/lists/*
# Pinned SHA-256 of every archive (amd64 + arm64), copied from the releases'
# checksums files and cross-checked against the GitHub release asset digests.
COPY <<'EOF' /recon-tools.sha256
ffae5b25138cb27b58900b9b5849e02d0390385fce404252d32e469f2a0e97ac  alterx_0.1.0_linux_amd64.zip
14dfdaebfee0ecce559afacf62e9e15e9f8aa7dd8a2a659d9e0b3bc2dbb4419f  alterx_0.1.0_linux_arm64.zip
438b964653056dd51dcfe614b1a16f8bced3cc48a1d27bc07cc6fdf2ef2a9533  dnsx_1.3.1_linux_amd64.zip
dd657dd1ccee5e137eca2dbad0e97dbd067555f744adb97efcda774f1b2fbde1  dnsx_1.3.1_linux_arm64.zip
04c90929d8b20afec1ba859036beb86277cefa91e48adeff770137c9b37a9866  httpx_1.13.1_linux_amd64.zip
b31b6dab655705187cd739423125726f569286dbe11f320483e3352fa1a54e91  httpx_1.13.1_linux_arm64.zip
1b7e2f1c2f61b36b8d3ce9857f0f338ad7dba47c32274465c77e868bcbc5eeeb  interactsh-client_1.4.1_linux_amd64.zip
53cb19b97fa39ffe152903f61ca0359a2a98b413e9d1d78250d604f0f4308579  interactsh-client_1.4.1_linux_arm64.zip
143281b738bfc745469447930529c085ac84122cf5c94ed25ed54542f1a8f59f  katana_1.9.0_linux_amd64.zip
363fcda8823f246bab8a3ede695dd4432c22dfd2a5a958ce653e28e32e2e13db  katana_1.9.0_linux_arm64.zip
6b93fd5d512fc571398cc1c3aae47afcd8573741a4cb9245ff6b30e88700b2e7  naabu_2.8.0_linux_amd64.zip
855d3d383183ff9d8549f889cfb4c0530882942973d1dfa7a19d34c0345901dc  naabu_2.8.0_linux_arm64.zip
ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6  nuclei_3.11.1_linux_amd64.zip
8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07  nuclei_3.11.1_linux_arm64.zip
a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37  subfinder_2.17.0_linux_amd64.zip
24913d49dddc1d3a5e99a4a7580da5be980959b9415b96f52c4f7f4124392190  subfinder_2.17.0_linux_arm64.zip
9458e2066d311f9d96973a6a103922fe2529ee98f1061eff464917f6f22809d4  tlsx_1.5.0_linux_amd64.zip
04238d8df8f4e3ec4bd11608d2bcb9528287c0e8723bd57f5687818b9d71b9af  tlsx_1.5.0_linux_arm64.zip
EOF
RUN <<'EOF'
set -eu
case "$TARGETARCH" in amd64|arm64) ;; *) echo "recon-tools: unsupported arch $TARGETARCH" >&2; exit 1 ;; esac
mkdir -p /out/bin /work && cd /work
# fetch <repo> <version> <archive-prefix> <checksums-file> <binary>
# (checksums file names differ between projects: naabu-checksums.txt, katana-<v>-checksums.txt)
fetch() {
  repo=$1 ver=$2 prefix=$3 sums=$4 bin=$5
  asset="${prefix}_${ver}_linux_${TARGETARCH}.zip"
  base="https://github.com/projectdiscovery/${repo}/releases/download/v${ver}"
  echo "recon-tools: $repo v$ver -> $asset"
  curl -fsSL --retry 3 --proto '=https' --tlsv1.2 -o "$asset" "$base/$asset"
  curl -fsSL --retry 3 --proto '=https' --tlsv1.2 -o "$sums" "$base/$sums"
  # 1) the exact entry for this archive must exist in the published checksums
  grep -E "^[0-9a-f]{64}  ${asset}\$" "$sums" > "$asset.sha256" \
    || { echo "recon-tools: $asset not listed in $sums" >&2; exit 1; }
  # 2) ... and be identical to the pinned line (a re-tagged/re-uploaded release fails)
  grep -qxF -f "$asset.sha256" /recon-tools.sha256 \
    || { echo "recon-tools: $asset hash differs from the pin in /recon-tools.sha256 (bump the pin)" >&2; exit 1; }
  sha256sum -c "$asset.sha256"
  unzip -o -j -q "$asset" "$bin" -d /out/bin
  chmod 0755 "/out/bin/$bin"
}
fetch subfinder  "$SUBFINDER_VERSION"  subfinder         "subfinder_${SUBFINDER_VERSION}_checksums.txt"   subfinder
fetch dnsx       "$DNSX_VERSION"       dnsx              "dnsx_${DNSX_VERSION}_checksums.txt"             dnsx
fetch httpx      "$HTTPX_VERSION"      httpx             "httpx_${HTTPX_VERSION}_checksums.txt"           httpx
fetch naabu      "$NAABU_VERSION"      naabu             "naabu-checksums.txt"                            naabu
fetch nuclei     "$NUCLEI_VERSION"     nuclei            "nuclei_${NUCLEI_VERSION}_checksums.txt"         nuclei
fetch tlsx       "$TLSX_VERSION"       tlsx              "tlsx_${TLSX_VERSION}_checksums.txt"             tlsx
fetch katana     "$KATANA_VERSION"     katana            "katana-${KATANA_VERSION}-checksums.txt"         katana
fetch alterx     "$ALTERX_VERSION"     alterx            "alterx_${ALTERX_VERSION}_checksums.txt"         alterx
fetch interactsh "$INTERACTSH_VERSION" interactsh-client "interactsh_${INTERACTSH_VERSION}_checksums.txt" interactsh-client
ls -la /out/bin
EOF

FROM python:3.12-slim-bookworm
ARG TARGETARCH
# 常用工具：ripgrep / curl / vim，加一批 recon 常备件（按需增删）。
# Node 从 NodeSource 装 24.x（Active LTS）：bookworm 自带的 apt nodejs 是 18，Playwright 要求 >=20；
# 20.x 已于 2026-04 停止维护，不再有安全更新。
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
    && curl -fsSL https://deb.nodesource.com/setup_24.x | bash - \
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
# Recon toolbox (binaries from the recon-tools stage above; usage in
# skills/recon-toolbox/SKILL.md). naabu links libpcap dynamically. No Python httpx
# CLI is installed and /usr/local/bin precedes /usr/bin on PATH, so `httpx` is
# ProjectDiscovery httpx (`pd-httpx` is an unambiguous alias). The build fails if
# any binary does not run or has an unresolved shared library.
RUN apt-get update && apt-get install -y --no-install-recommends libpcap0.8 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=recon-tools /out/bin/ /usr/local/bin/
COPY skills/recon-toolbox/wordlist-subdomains.txt /usr/share/recon/wordlist-subdomains.txt
RUN printf '%s\n' 1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 9.9.9.9 208.67.222.222 > /usr/share/recon/resolvers.txt \
    && chmod 0755 /usr/share/recon && chmod 0644 /usr/share/recon/* \
    && ln -sf httpx /usr/local/bin/pd-httpx \
    && for t in subfinder dnsx httpx naabu nuclei tlsx katana alterx interactsh-client; do \
         ! ldd "/usr/local/bin/$t" 2>/dev/null | grep -q 'not found' || { echo "$t: missing shared library" >&2; exit 1; }; \
         "/usr/local/bin/$t" -version >/dev/null 2>&1 || { echo "$t: -version failed" >&2; exit 1; }; \
       done \
    && httpx -version 2>&1 | grep -q 'Current Version'
# No nuclei templates are baked in and nuclei must not fetch them on its own at run
# time: templates are operator-provided (-t <dir>).
ENV DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD=true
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
