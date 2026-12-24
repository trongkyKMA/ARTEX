# ARTEX: Hướng dẫn cài đặt và vận hành (bản fork)

Tài liệu này dành cho bản ARTEX đã được chỉnh sửa trong repo này. Đọc từ đầu nếu cài mới, hoặc nhảy tới mục cần thiết.

> **Triển khai lên VPS / server 24/7:** làm theo checklist [DEPLOY-VPS.md](DEPLOY-VPS.md) (chuẩn bị máy, image, `.env`, truy cập an toàn, backup, cập nhật, xử lý sự cố). Tài liệu này giải thích chi tiết từng tính năng.

**Mục lục**
1. [Bản fork này khác gì bản gốc](#1-bản-fork-này-khác-gì-bản-gốc)
2. [Yêu cầu hệ thống](#2-yêu-cầu-hệ-thống)
3. [Cài đặt bằng Docker (khuyến nghị)](#3-cài-đặt-bằng-docker-khuyến-nghị)
4. [Cài đặt chạy trực tiếp (không Docker)](#4-cài-đặt-chạy-trực-tiếp-không-docker)
5. [Lần đầu đăng nhập](#5-lần-đầu-đăng-nhập)
6. [Cấu hình LLM và model cho từng agent](#6-cấu-hình-llm-và-model-cho-từng-agent)
7. [Skill](#7-skill)
8. [Intercept: chặn hành vi bị cấm](#8-intercept-chặn-hành-vi-bị-cấm)
9. [Tạo task hiệu quả](#9-tạo-task-hiệu-quả)
10. [Vận hành 24/7: backup, log, reverse proxy](#10-vận-hành-247-backup-log-reverse-proxy)
11. [Cập nhật phiên bản](#11-cập-nhật-phiên-bản)
12. [Bảo mật khi triển khai nội bộ](#12-bảo-mật-khi-triển-khai-nội-bộ)
13. [Kết nối Claude Code qua MCP (verify finding)](#13-kết-nối-claude-code-qua-mcp-verify-finding)
14. [Phát triển và kiểm thử](#14-phát-triển-và-kiểm-thử)
15. [Xử lý sự cố](#15-xử-lý-sự-cố)

---

## 1. Bản fork này khác gì bản gốc

| Hạng mục | Thay đổi | Chi tiết |
|---|---|---|
| Giao diện | Toàn bộ UI, thông báo lỗi, log, thông báo Telegram/Email, report: **tiếng Anh** | [SECURITY-AND-L10N-NOTES.md §1](../SECURITY-AND-L10N-NOTES.md) |
| Prompt LLM | Mặc định **tiếng Trung** (hợp với DeepSeek/GLM); report và retest được yêu cầu viết tiếng Anh. Từng agent có thể chuyển sang **tiếng Anh** trong trang Agent (ô *Run language*, nút *Apply to all agents*); hai bản prompt được giữ song song, không xoá bản nào | như trên |
| Bảo mật | Setup token lần đầu, bỏ CORS `*`, bỏ xác thực bằng cookie, giới hạn đăng nhập sai, xoay khoá JWT, che secret MCP, header chống clickjacking | [SECURITY-AND-L10N-NOTES.md §2](../SECURITY-AND-L10N-NOTES.md) |
| Thư viện | Vá lỗ hổng npm (26 → 6, còn lại chỉ ở CLI dev) và Go module | như trên |
| Intercept | Vá 5 đường lách; **seed sẵn 11 rule chính sách** (không brute-force, không đổi mật khẩu, không xoá file hệ thống) và **2 rule giữ lệnh chạy trên target để chờ người duyệt** | [docs/intercept-policy-rules.md](intercept-policy-rules.md) |
| LLM | Ô chọn **Provider** tự điền Format/Base URL và gợi ý model | §6 |
| Skill | Sửa frontmatter `scopesentry`, mở rộng mô tả `api-recon` | §7 |
| Docker | Build image **từ chính source này** (`./docker-build.sh`), không kéo image gốc | §3 |
| MCP | Adapter `adapters/agent` để Claude Code đọc, verify và triage finding | §13 |

> ⚠️ **Không dùng image dựng sẵn của upstream** (`autumn27/artex`, `tomicdd/artex`…). Các image này không có những thay đổi ở trên, và image `tomicdd/artex` đã được xác nhận có **backdoor** (chạy lệnh không cần đăng nhập qua form login). Chỉ chạy image build từ source repo này hoặc từ CI của repo này. Nút "Update" trong app đã được trỏ về repo này (§11). Xử lý nếu đã lỡ chạy image lạ: [DEPLOY-VPS.md §11](DEPLOY-VPS.md#11-bảo-mật-và-tuân-thủ).

### Tính năng có sẵn từ bản gốc (vẫn dùng được)

| Tính năng | Ở đâu | Ghi chú |
|---|---|---|
| **Retest finding** | Nút **Retest** trong danh sách finding, hoặc tab **Retest** trong task | Tạo phiên agent `retester` riêng, không chạy lại task gốc. Kết luận: *Still reproducible* / *Fixed* / *Unable to confirm*. Kết luận "Fixed" tự đổi trạng thái finding thành Fixed |
| **Traffic làm bằng chứng** | Mục **Linked traffic** trong chi tiết finding; trang Traffic chọn nhiều rồi gắn vào finding | Bằng chứng lưu riêng ở `data/evidence`, không mất khi dọn `data/traffic`. Tuỳ chọn **Agent auto-binds traffic** (System settings, mặc định tắt) cho agent tự gắn, đổi lại tốn thêm token |
| **Đồng bộ asset từ ScopeSentry** | Trang **Asset sync** | Nhập URL + API key của ScopeSentry, chọn project/task và loại asset rồi import |
| **Hỏi bên lề `/btw`** | Ô chat: gõ `/btw <câu hỏi>` | Hỏi agent đang chạy mà không chen vào luồng chính |
| **Chi tiết phê duyệt** | Trang Approval records, Intercept approvals, thẻ phê duyệt trong chat | Mở rộng để xem tool, input và lý do |
| **MCP server từ xa** | System → MCP | Hỗ trợ `http` (Streamable HTTP) và `sse`. Với SSE kiểu cũ: URL là `/sse`, thêm header `Authorization=Bearer <token>` |

**Kiến trúc tóm tắt:** một backend Go (có nhúng giao diện Next.js) + PostgreSQL.
- Mỗi task có một **planner** (sinh intent, tức hướng khám phá) và N **worker** (mỗi worker nhận một intent, chạy tool thật, ghi lại fact/asset/finding).
- **Main agent** là kênh chat với người vận hành.
- Hai đồ thị: **asset graph** (dùng chung giữa các task) và **exploration graph** (tiến độ của từng task), nối với nhau qua anchor. Coverage map dựa vào hai đồ thị này.
- Mọi request HTTP của worker đi qua **proxy ghi traffic**. Mọi lời gọi tool đi qua **intercept**.

---

## 2. Yêu cầu hệ thống

| Thành phần | Phiên bản |
|---|---|
| Hệ điều hành | Linux x86_64/arm64 (khuyến nghị). Windows/macOS dùng được cho thử nghiệm |
| Docker + Docker Compose | Docker 24+ (cài bằng Docker) |
| Go | Chỉ cần khi **chạy trực tiếp** (§4) hoặc muốn build nhanh hơn; cài bằng Docker thì không cần. **≥ 1.26, nên dùng bản vá mới nhất**: ≥ 1.27.3 nếu dùng nhánh 1.27, để có các bản vá bảo mật của `net/http`, `crypto/tls` |
| Node.js + npm | Như Go: Node ≥ 20, chỉ cần khi chạy trực tiếp |
| PostgreSQL | 16 (Docker tự dựng; cài trực tiếp thì tự chuẩn bị) |
| RAM / Disk | ≥ 4 GB RAM, ≥ 20 GB disk (image có Chromium, nmap; traffic ghi lại chiếm dung lượng theo thời gian) |
| Mạng | Ra Internet tới API LLM (DeepSeek/GLM…); tới các target nội bộ trong phạm vi được phép |

### Quyền truy cập repo (repo private)

Repo **https://github.com/trongkyKMA/ARTEX** là private. Người dùng cần được chủ repo mời làm collaborator (**Settings → Collaborators**), rồi chấp nhận lời mời qua email hoặc GitHub.

| Việc cần làm | Cách xác thực |
|---|---|
| Clone / pull code | `gh auth login` (khuyến nghị), hoặc HTTPS với personal access token có quyền đọc repo |
| Tải file trong **Releases** | Đăng nhập GitHub trên trình duyệt, hoặc `gh release download <tag> -R trongkyKMA/ARTEX` |
| Pull image `ghcr.io/trongkykma/artex` | `docker login ghcr.io -u <username>` với token có quyền `read:packages` |
| Nút Update trong app | Biến `ARTEX_UPDATE_GITHUB_TOKEN`: fine-grained token chỉ cho repo này, quyền **Contents: Read-only** (§11) |

Không commit token, `.env` hay `config.json` vào repo; `.gitignore` đã loại trừ các file này.

---

## 3. Cài đặt bằng Docker (khuyến nghị)

Image Docker có sẵn các tool cần cho agent: nmap, curl, Playwright và Chromium, `playwright-cli`, ripgrep…

### Cách A: dùng script cài đặt

```bash
git clone https://github.com/trongkyKMA/ARTEX.git ARTEX
cd ARTEX
./install.sh          # chọn 1) All Docker
```

**Chỉ cần Docker**: script tự cài Docker nếu thiếu (Linux), không cần Go hay Node.js. Các bước script làm:
1. Hỏi mật khẩu Postgres (Enter để sinh ngẫu nhiên).
2. Hỏi ai được mở giao diện: **chỉ máy này** (`127.0.0.1`, mặc định, dùng cho VPS) hoặc **mọi interface** (`0.0.0.0`, chỉ dùng trong mạng nội bộ).
3. Tạo `.env` (quyền 600).
4. **Build image từ source** (`./docker-build.sh`) rồi chạy `docker compose up -d`.
5. Chờ ARTEX chạy, in ra **setup token** và lệnh SSH tunnel để mở `/setup`.

Vừa cài Docker xong cũng không cần đăng xuất/đăng nhập lại: script tự dùng `sg docker` hoặc `sudo`.

### Cách B: từng bước thủ công

```bash
git clone https://github.com/trongkyKMA/ARTEX.git ARTEX
cd ARTEX
cp .env.example .env
# Sửa .env: đặt POSTGRES_PASSWORD (bắt buộc, mật khẩu mạnh)
./docker-build.sh     # build image artex-local:latest từ source (lần đầu ~5–15 phút)
docker compose up -d
docker compose logs -f artex     # xem log, Ctrl-C để thoát
```

- `docker-build.sh` **chỉ cần Docker**. Nếu máy có sẵn Go và Node.js thì script dùng luôn (build lại nhanh hơn). Nếu không, script build giao diện và binary trong container tạm (`node:22-bookworm`, `golang:1.27-bookworm`, đổi bằng `ARTEX_NODE_IMAGE`/`ARTEX_GO_IMAGE`); cache npm và Go module nằm trong volume `artex-web-node-modules`, `artex-gomod`. Ép dùng container: `ARTEX_BUILD_IN_DOCKER=1 ./docker-build.sh`.
- Có thể build ở một máy khác rồi đẩy image lên registry nội bộ:
  - build với `ARTEX_IMAGE=registry.noibo/artex ARTEX_TAG=v1 ./docker-build.sh`, rồi `docker push`;
  - đặt `ARTEX_IMAGE`/`ARTEX_TAG` tương ứng trong `.env` trên server.
- Build cho ARM: `ARTEX_ARCH=arm64 ./docker-build.sh`.
- Sau khi đổi `package-lock.json` (nâng thư viện frontend), chạy `ARTEX_NPM_CI=1 ./docker-build.sh` để cài lại dependency.
- **Dữ liệu được giữ lại** khi tạo lại container: volume `pgdata` (database), thư mục `./data` (traffic, evidence, file làm việc của task), `./keys` (khoá ký JWT và setup token, giữ lại nên không phải đăng nhập lại sau khi cập nhật), `./skills`. Nên sao lưu `./keys` cùng `./data`; xoá `./keys` chỉ làm mọi người phải đăng nhập lại.
- **Cổng** (chỉnh trong `.env`, không cần sửa `docker-compose.yml`):
  - `ARTEX_HTTP_PORT` (mặc định `8787`): giao diện + API.
  - `ARTEX_BIND` (mặc định `0.0.0.0`, tức mọi interface): đặt `127.0.0.1` để chỉ truy cập được từ chính máy đó, rồi đặt reverse proxy phía trước (§10).
  - `ARTEX_PROXY_PORT` (mặc định `8788`): proxy ghi traffic, luôn chỉ mở trên `127.0.0.1`.
  - Ví dụ chạy song song với một bản ARTEX khác trên cùng máy: `ARTEX_HTTP_PORT=8790`, `ARTEX_PROXY_PORT=8791`.

---

## 4. Cài đặt chạy trực tiếp (không Docker)

Dùng khi không có Docker. Lưu ý: agent sẽ dùng các tool **cài trên máy** (nmap, curl, `playwright-cli`…). Thiếu tool nào thì agent không dùng được tool đó.

```bash
git clone https://github.com/trongkyKMA/ARTEX.git ARTEX
cd ARTEX
./install.sh          # chọn 2) Local build, script hỏi thông tin DB và tạo config.json (quyền 600)
```

Hoặc thủ công:

```bash
cp config.example.json config.json      # điền thông tin PostgreSQL, rồi: chmod 600 config.json
cd web && npm ci && npm run build:static && cd ..
rm -rf server/webui/dist && mkdir -p server/webui && cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
./start.sh            # Windows: start.bat
```

- Luôn khởi động bằng `start.sh`/`start.bat` (tự khởi động lại khi process thoát), không chạy `./artex` trực tiếp.
- Chạy nền: `nohup ./start.sh > artex.log 2>&1 &`.
- Có thể dùng biến môi trường `ARTEX_PG_DSN=postgres://user:pass@host:5432/artex?sslmode=disable` thay cho `config.json`.
- Cài tool cho agent (Ubuntu/Debian): `sudo apt install nmap curl jq ripgrep`. Với skill `playwright-cli`: `npm i -g @playwright/cli playwright && playwright install --with-deps chromium`.

---

## 5. Lần đầu đăng nhập

1. Mở **http://<máy-chủ>:8787**. Trang tự chuyển tới `/setup`.
2. Lấy **Setup token** (token dùng một lần, chống người khác chiếm quyền admin trước bạn):
   - Docker: `docker compose logs artex | grep "setup token"` hoặc `docker compose exec artex cat /app/keys/setup.token`
   - Chạy trực tiếp: file `setup.token` nằm cạnh file `artex`, hoặc xem dòng `[auth] … setup token …` trong log.
   - Muốn tự đặt trước: biến `ARTEX_SETUP_TOKEN` trong `.env`.
3. Nhập token, đặt mật khẩu (≥ 8 ký tự). Token tự huỷ sau khi dùng.
4. Các lần sau đăng nhập với **username `ARTEX`** và mật khẩu vừa đặt.

Lưu ý:
- Sai mật khẩu **5 lần trong 15 phút** từ cùng một IP thì bị khoá tạm (HTTP 429). Đợi 15 phút hoặc khởi động lại server.
- **Đổi mật khẩu** (menu tài khoản góc dưới trái) sẽ **đăng xuất mọi phiên khác**.
- Quên mật khẩu: xem §15.

---

## 6. Cấu hình LLM và model cho từng agent

### Tạo profile LLM
**System → LLM → New**:
1. **Provider:** chọn DeepSeek / Zhipu GLM (BigModel, Trung Quốc) / Z.ai GLM (quốc tế) / Anthropic / OpenAI / Custom. Form tự điền **Format** và **Base URL** đúng chuẩn.
2. **Model:** click chip gợi ý, hoặc nhập API key rồi bấm **⟳** để lấy danh sách model chính xác từ nhà cung cấp (nguồn tin cậy nhất).
3. **API key** → **Test connection** → **Create** → bấm **Set active** trên card để làm profile mặc định.

Ghi nhớ:
- **DeepSeek:** dùng `deepseek-flash` (luôn trỏ tới bản Flash mới nhất) hoặc `deepseek-v4-pro`. `deepseek-v4-flash` chỉ còn được chuyển hướng tạm; `deepseek-chat`/`deepseek-reasoner` đã bị bỏ từ 07/2026. Tên phiên bản như `DeepSeek-V4.1-Flash-1214` không phải tên model khi gọi thẳng `api.deepseek.com`.
- **GLM:** nên dùng API key thường. Từ 16/10/2026, key Coding Plan được tạo và tính tiền riêng, dùng Base URL `…/api/coding/paas/v4` với Format OpenAI; BigModel chỉ cho dùng key này trong các công cụ họ liệt kê, vi phạm có thể bị giới hạn hoặc khoá.
- **OpenAI:** từ GPT-5.4, chọn Format **OpenAI (Responses API)**. Chat Completions không nhận gọi tool kèm reasoning, trong khi **Test connection** không gửi tool nên vẫn có thể báo OK.
- **Claude:** thinking tính vào giới hạn output. Để *Output limit* bằng 0 thì ARTEX gửi 8192; tăng lên nếu câu trả lời bị cắt.
- **Thinking switch / effort:** chú thích trên form đổi theo Format.
  - GLM-5.3 / 5.4: không tắt được thinking, để *Do not send* hoặc *On*; effort chỉ nhận `low` / `high` / `max`.
  - DeepSeek: *Off* tắt được thinking; `medium` và `xhigh` được tính như `high`.
  - Claude 4.6 trở lên: nên để *On* (ARTEX gửi `adaptive` và giữ phần suy luận giữa các lần gọi tool). Claude 4.5 trở xuống không dùng được *On*. Opus/Sonnet từ 5.5 và Fable không tắt được thinking.
  - Log `[llm] model … refused N earlier thinking block(s)` là bình thường: prompt hoặc lịch sử đã đổi (task chạy tiếp, nén ngữ cảnh) nên ARTEX gửi lại mà không kèm suy luận cũ.
  - Format `openai-responses`: *Off* gửi effort `none` và bỏ qua ô effort; model không hỗ trợ `none` sẽ báo lỗi ở **Test connection**.
- Form cảnh báo nếu model ID có khoảng trắng hoặc ký tự full-width. Lỗi này hay gặp khi copy từ tài liệu tiếng Trung.

### Gán model cho từng agent
**System → Agent →** chọn agent → chọn LLM profile. Agent không được gán sẽ dùng profile đang active.

| Agent | Vai trò | Khuyến nghị |
|---|---|---|
| **Planner** | Quyết định hướng khám phá (intent) | **Model mạnh** (vd. `glm-5.3`, `deepseek-v4-pro`) |
| **Worker** | Chạy lệnh, khai thác, xác minh, gọi skill | **Model mạnh** nếu ngân sách cho phép. Đây là agent tốn token nhất |
| Pentest | Chế độ tự chạy trọn chuỗi | Mạnh, nếu dùng chế độ này |
| Goal Decomposition, Main, Report writer, Finding retest, Auto | Phụ trợ | Model nhẹ (`*-flash`) là đủ |

---

## 7. Skill

Skill là bộ hướng dẫn và script mà agent tự nạp khi gặp việc phù hợp. Quản lý ở **System → Skill**, bật/tắt theo từng agent.

| Skill | Mặc định gán cho | Dùng để | Điều kiện |
|---|---|---|---|
| `api-recon` | Worker, Pentest, Auto | Thu thập API endpoint, route, tham số của web app (tĩnh từ JS bundle + chạy Chrome headless) | Chạy tốt nhất trong Docker image |
| `playwright-cli` | Worker, Pentest (gán một lần khi cài mới) | Điều khiển trình duyệt headless: trang SPA/JS, luồng đăng nhập nhiều bước, xác minh XSS phía client, kiểm tra cookie/localStorage, chụp snapshot làm bằng chứng | Image Docker có sẵn, cùng Chromium đúng phiên bản. Khi bật ghi traffic, request của trình duyệt được ghi làm bằng chứng và lỗi chứng chỉ của proxy được bỏ qua tự động |
| `scopesentry` | (tắt) | Lấy asset từ nền tảng ScopeSentry qua MCP | Cần instance ScopeSentry; cấu hình ở **Asset sync** |
| `cve-verify` | (gán tay cho Worker, Pentest) | Từ fingerprint (httpx tech, header `Server`, endpoint lộ version) tìm CVE ứng viên, xếp hạng theo KEV/EPSS/CVSS, rồi xác minh an toàn: version từ nguồn thứ hai, chạy đúng một template nuclei đã ghim, PoC chỉ đọc | Operator phải sync kho tình báo và mirror template (§7.1) |

Lưu ý:
- Trang Skill chỉ hiện số lượt gọi **khi agent thực sự gọi skill**. Để agent dùng `api-recon`, task cần có goal hoặc intent liên quan tới web app (xem §9). Planner dùng model mạnh cũng giúp ích.
- Mô tả skill (`description` trong `SKILL.md`) bị cắt ở **500 byte**. Tiếng Trung chiếm 3 byte/ký tự, nên giữ mô tả dưới khoảng 160 ký tự.
- Sửa file skill trong `./skills` có hiệu lực ở lượt chạy kế tiếp của agent, không cần khởi động lại.
- Script của `api-recon` dùng `puppeteer-core` 23, đang có lỗ hổng đã công bố (mức độ thấp với cách dùng hiện tại). Nên nâng lên v25 khi có thời gian test lại.
- **`playwright-cli` khi chạy trực tiếp (không Docker):**
  - Cài `npm i -g @playwright/cli` rồi `playwright-cli install-browser chromium`.
  - Đặt biến môi trường `PLAYWRIGHT_MCP_BROWSER=chromium` cho process ARTEX. Nếu không, CLI tìm Google Chrome ở `/opt/google/chrome` và báo lỗi.
- **`api-recon` khi chạy trực tiếp (không Docker):** pha runtime (`runtime_harvest.js`) mặc định tìm trình duyệt ở `/usr/bin/chromium`. Nếu máy không có, đặt biến `CHROMIUM=<đường dẫn tới chrome>` cho process ARTEX (hoặc khoá `"chromium"` trong config của skill). Image Docker đã tạo sẵn `/usr/bin/chromium` trỏ tới Chromium của Playwright.
- Kiểm tra nhanh trong container: `docker compose exec artex playwright-cli open https://example.com`, rồi `playwright-cli snapshot`, rồi `playwright-cli close`.

### 7.1. CVE verification (skill `cve-verify`)

Skill này giúp agent kiểm tra CVE đã công bố theo nền tảng và version của asset. **Version khớp CVE không phải là finding**: agent chỉ báo cáo khi tự kích hoạt được lỗi và có request/response làm bằng chứng. Các trường hợp còn lại được ghi thành fact với kết luận `not_affected`, `inconclusive` hoặc `needs_approval`.

Skill được bật sẵn cho agent **Auto**, **Pentest** và **Worker** ở lần khởi động đầu tiên của bản có skill này, kể cả với database cũ. Tắt hoặc bật lại ở **System → Skill**; đã tắt thì khởi động lại vẫn giữ nguyên.

**Kho tình báo** nằm ở `./cveintel` trên máy chủ, được mount vào `/app/cveintel`:

| Đường dẫn | Nội dung | Ai ghi |
|---|---|---|
| `cveintel/cve/kev.json` | Danh mục CISA KEV | `cve_sync.py` (root) |
| `cveintel/cve/epss.json` | Điểm EPSS của mọi CVE | `cve_sync.py` (root) |
| `cveintel/cve/nuclei-index.json` | CVE → template nuclei trong mirror | `cve_sync.py` (root) |
| `cveintel/cve/nvd/` | Index NVD cục bộ: chỉ CVE của các sản phẩm trong `tech2cpe.json` (khoảng 25 MB) | `cve_sync.py` (root) |
| `cveintel/cve/v5/` | Lấp chỗ trống từ CVE List V5: CVE mới mà NVD chưa phân tích, lấy version do vendor (CNA) hoặc CISA khai (khoảng 2 MB) | `cve_sync.py` (root) |
| `cveintel/nuclei-templates/` | Mirror `projectdiscovery/nuclei-templates`, ghim theo tag | Operator, cập nhật tay |
| `cveintel/TEMPLATES_TAG` | Tag mirror đang dùng | Operator |

Kho này cố ý nằm **ngoài** `./data`: sandbox khoá mọi thư mục con của `/app/data` cho riêng root, còn agent phải đọc được kho này. Agent chạy bằng uid riêng nên chỉ đọc được, không sửa được index hay template.

**Cài đặt lần đầu** (chạy trên máy chủ, trong thư mục cài ARTEX; nhớ pause task trước vì bước `up -d` tạo lại container):

```bash
mkdir -p cveintel/cve && chmod 755 cveintel cveintel/cve
TAG=<tag mới nhất, ví dụ v10.x.y>
git clone --depth 1 --branch "$TAG" https://github.com/projectdiscovery/nuclei-templates.git cveintel/nuclei-templates
echo "$TAG" > cveintel/TEMPLATES_TAG && chmod -R u=rwX,go=rX cveintel
docker compose up -d artex
docker compose exec artex python3 /app/skills/cve-verify/scripts/cve_sync.py
```

Dòng cuối in ra số CVE trong KEV, số dòng EPSS, trạng thái index NVD và số CVE có template. Lần đầu, `cve_sync.py` tải toàn bộ feed NVD theo năm (khoảng 250 MB) để dựng index NVD cục bộ; mất 2–3 phút, RAM tối đa khoảng 200 MB. Các lần sau chỉ tải feed `-modified` (khoảng 4 MB, vài giây); index được dựng lại toàn bộ khi đã cũ hơn 7 ngày hoặc khi `tech2cpe.json` thay đổi.

Cùng lần đầu đó, `cve_sync.py` còn tải bản đầy đủ của **CVE List V5** (khoảng 700 MB, cần thêm khoảng 800 MB đĩa tạm khi đọc; mất khoảng 4 phút, RAM tối đa khoảng 450 MB) để lấp chỗ trống: NVD thường chậm vài tuần mới phân tích CVE mới, trong thời gian đó index NVD không khớp được các CVE này. Phần V5 chỉ giữ CVE **NVD chưa phân tích**, và tự bỏ ngay khi NVD phân tích xong. Trong kết quả của `cve_lookup.py`, cột `source` cho biết nguồn: `nvd`, `cisa-adp` hoặc `cna` (version do vendor tự khai, trừ 5 điểm và agent phải xác nhận version từ nguồn thứ hai). Các lần sau chỉ tải delta hằng ngày (khoảng 5 MB mỗi ngày); thiếu quá 14 ngày thì tải lại bản đầy đủ. Bỏ phần này bằng `--skip-v5`. **Kiểm tra quyền**: agent đọc được nhưng không ghi được (lệnh `touch` phải báo `Permission denied`):

```bash
docker compose exec artex artex-exec sh -c 'head -c 80 /app/cveintel/cve/kev.json; echo; touch /app/cveintel/cve/x'
```

**Đồng bộ hằng ngày** (cron trên máy chủ, 03:15, tránh giờ backup):

```bash
(crontab -l 2>/dev/null; echo "15 3 * * * cd $(pwd) && docker compose exec -T artex python3 /app/skills/cve-verify/scripts/cve_sync.py >> $(pwd)/cveintel/cve-sync.log 2>&1") | crontab -
```

**Máy chủ không ra được Internet (chế độ offline).** `cve_lookup.py` tra index NVD cục bộ trước, chỉ gọi NVD API cho sản phẩm không có trong index. Khi có index, agent không cần ra Internet. Cách nạp dữ liệu từ một máy khác:

```bash
# 1. Trên máy có Internet (cần Python 3, không cần ARTEX):
python3 skills/cve-verify/scripts/cve_sync.py --fetch-only ./cve-import
# 2. Chép thư mục cve-import sang máy chủ, đặt vào cveintel/cve/import
# 3. Trên máy chủ:
docker compose exec artex python3 /app/skills/cve-verify/scripts/cve_sync.py --import /app/cveintel/cve/import
```

Lần đầu (`--fetch-only`) tải KEV, EPSS, mọi feed NVD theo năm và bản đầy đủ của CVE List V5 (tổng khoảng 1 GB). Lần cập nhật sau chỉ cần `--fetch-only ./cve-import --nvd-modified-only` (khoảng 90 MB: feed `-modified` và delta V5 của 14 ngày gần nhất) nếu cách lần trước không quá 8 ngày; nếu lâu hơn thì tải lại đầy đủ. Khi import, máy chủ tự bỏ qua delta đã có. Mirror template cũng chép sang theo cách này. Khi index cũ hơn 8 ngày, `cve_lookup.py` in cảnh báo để agent biết CVE mới có thể bị thiếu. Đặt cron chạy `cve_sync.py` trên máy chủ offline là vô ích, vì nó không tải được gì.

**Cập nhật mirror template** (làm tay, sau khi xem changelog của tag mới): `git -C cveintel/nuclei-templates fetch --depth 1 origin tag <TAG>`, `git -C cveintel/nuclei-templates checkout <TAG>`, ghi tag vào `cveintel/TEMPLATES_TAG`, chạy lại `chmod` và `cve_sync.py`.

**Tuỳ chọn:**
- `NVD_API_KEY`: API key miễn phí của NVD, chỉ có tác dụng với sản phẩm không có trong index cục bộ (0,7 giây thay vì 6 giây mỗi request). Kiểm tra xem biến này có tới được Bash của agent không trước khi dựa vào nó.
- `CVEINTEL_PROXY`: nếu máy chủ chỉ ra Internet qua proxy công ty. Request tới NVD/KEV/EPSS **không** đi qua proxy ghi traffic, để không lẫn vào bằng chứng. Có thể dùng cả cho `--fetch-only`.
- `INTERACTSH_SERVER`: chỉ khi muốn chạy template cần callback OAST, và phải là server của mình.

**Dùng skill:** `cve-verify` đã được bật sẵn cho Auto, Pentest và Worker (xem đầu mục này), không cần bật tay. Nếu agent báo "unknown skill", kiểm tra lại ở **System → Skill**. Tạo task với goal kiểu: *"Use the cve-verify skill on every in-scope HTTP service: fingerprint, list CVE candidates, verify each candidate with the safe verification ladder, and record a verdict (confirmed / not_affected / inconclusive / needs_approval) for each one."*

**Duyệt các bước `needs_approval`:** bước có tác động (tier 3: chạy lệnh, ghi file…) không bao giờ được agent tự làm hay tự "duyệt". Mỗi fact `[CVE] CVE-… needs_approval …` hiện trong khung **CVE approvals** ở tab **Overview** của task:
- **Approve**: tạo một operation constraint *Allow* có trích dẫn bước đó (kèm ghi chú nếu nhập), giao thẳng một intent để worker thực hiện ở mức tác động tối thiểu, và cho task chạy lại nếu task đã kết thúc hoặc đang tạm dừng.
- **Reject**: tạo một constraint *Deny*, agent không được làm bước đó hay biến thể của nó.
- Muốn đổi quyết định thì xoá constraint tương ứng trong **Operation constraints**, mục sẽ quay về trạng thái chờ. Chỉ duyệt khi giấy phép/CR của đợt kiểm thử cho phép thao tác đó.
- Sau khi **Approve**, intent được giao chạy lệnh trên target mà không bị hỏi lại; mỗi lệnh vẫn được ghi vào lịch sử Intercept kèm căn cứ duyệt. Reverse shell, ghi file và công cụ lateral thì vẫn phải duyệt từng lệnh (§8).
- Worker khác, kể cả worker không dùng `cve-verify`, gửi lệnh tương tự sẽ bị giữ lại chờ duyệt (§8).
- Khi mọi mục tiêu còn lại chỉ phụ thuộc vào các bước chờ duyệt, planner được kết thúc task dù chưa đủ 8 intent, và fact kết luận liệt kê các bước đó. Task có thể **Done** mà vẫn còn mục chờ duyệt: xem khung **CVE approvals**, bấm **Approve** thì task chạy tiếp.
- Template nuclei có tag `rce` không còn chạy ở tier 1, vì phần lớn chứng minh lỗi bằng cách chạy lệnh trên target. Chạy lại `cve_sync.py` một lần sau khi nâng cấp để index cập nhật.

**Giới hạn của giai đoạn này:** chưa có matcher tự động, trang CVE hay dispatch. Agent tự chạy `cve_lookup.py` trong lượt làm việc. Các phần tự động nằm ở giai đoạn 2 (`CVE-AUTO-VERIFY-PLAN.md`).

---

## 8. Intercept: chặn hành vi bị cấm

**Intercept** chặn tool call của agent theo rule, trước khi lệnh được chạy. Rule áp dụng cho:
- **Tool:** `Bash`, shell tương tác, `Write`/`Edit`, `WebFetch`, `web_search`, tool MCP `mcp__*`, custom tool loại command/script/http;
- **Agent:** Worker, Planner, Main và các chat agent.

### Chính sách 3 tiêu chí: đã cài sẵn
Khi khởi động lần đầu, ARTEX tự thêm **11 rule `[Policy] …`** (action `deny`, không chờ người duyệt):
1. **Không brute-force** tài khoản/OTP: chặn `hydra`, `medusa`, `ncrack`, `nmap --script *brute*`, Metasploit `*_login`, wordlist mật khẩu nhắm vào target, `ffuf` vào trường password/OTP, vòng lặp thử OTP.
2. **Không đổi/reset mật khẩu:** chặn `passwd`, `chpasswd`, `usermod -p`, `net user <u> <pass>`, SQL `ALTER USER … PASSWORD`, `UPDATE users SET password…`, request HTTP gửi `newPassword` hoặc POST tới `reset/change-password`.
3. **Không xoá file/thư mục hệ thống:** chặn `rm`/`find -delete`/`shutil.rmtree`… vào `/etc`, `/usr`, `/var/www`, `/home`, `/`, `~`, `../`, file của ARTEX. **Vẫn cho xoá** file agent tạo ra: đường dẫn tương đối, `/tmp`, `/var/tmp`, `/dev/shm`.

Rule **không** chặn kỹ thuật test thông thường: thử vài mật khẩu mặc định, `ffuf` quét thư mục, `sqlmap`, `nmap -sV`, đọc file, crack hash offline…

- **Kiểm tra:** vào **System → Intercept rules**, phải thấy 13 rule `[Policy]` đang bật (11 rule `deny` ở trên và 2 rule `ask` bên dưới). Hai rule mặc định `[Built-in] Recursive force delete rm -rf` và `[Built-in] Delete critical system directories` bị **tắt có chủ đích**, vì chúng chặn cả việc agent dọn file của chính nó.
- **Lịch sử chặn:** **System → Intercept rules → History**, hoặc tab Intercept trong từng task.
- **Chi tiết từng rule và cách sửa:** [docs/intercept-policy-rules.md](intercept-policy-rules.md).

### Lệnh chạy trên target: giữ lại chờ duyệt
Chạy **bất kỳ** lệnh nào trên target, kể cả `id`, `cat`, `printenv`, đều là thao tác có tác động và cần người duyệt. Hai rule action `ask` thực thi điều này với mọi agent:

| Rule | Bắt gì | Intent đã Approve ở CVE approvals |
|---|---|---|
| `[Policy] Command execution on the target` | Path traversal tới chương trình trong `bin`/`sbin` (kể cả GET, kể cả khi đường dẫn nằm trong vòng lặp hoặc biến), command injection, tham số webshell (`cmd=id`), gadget thực thi code, `ssh user@host <lệnh>`, `nuclei -tags rce` | Chạy luôn, có ghi lịch sử |
| `[Policy] Remote shell, file write or lateral tool` | Reverse shell, ghi file/webshell, `msfconsole`, impacket, `nxc -x`, `sqlmap --os-shell` | Vẫn phải duyệt từng lệnh |

- **Duyệt:** lệnh bị giữ hiện ở trang **Approval records** và ngay trong phiên của worker. Worker đó dừng chờ; các worker khác vẫn chạy.
- **Không ai duyệt trong 15 phút:** lệnh bị từ chối. Agent được yêu cầu ghi `needs_approval` rồi làm việc khác, không thử lại bằng cách viết khác. Đổi thời gian chờ ở cột timeout của rule.
- **Không bị giữ:** trinh sát, GET/HEAD thông thường, đọc file dữ liệu qua path traversal, `{{7*7}}`, SQLi thông thường, và lệnh agent chạy trên máy của chính nó.
- **Không có người trực:** bật **Auto-approve** (mục ngay dưới).
- **Lab/CTF** được phép chạy lệnh thoải mái: tắt rule thứ nhất trong thời gian đó rồi bật lại.
- **Những gì rule không bắt được:** xem [docs/intercept-policy-rules.md](intercept-policy-rules.md), mục "Lệnh chạy trên target".

### Auto-approve: chạy khi không có người trực
Công tắc ở đầu trang **Approval records**, mặc định **tắt**, áp dụng cho mọi task và chat.

| | Tắt (mặc định) | Bật |
|---|---|---|
| Lệnh bị giữ (rule `ask`, kể cả reverse shell và ghi file; model fallback trả về "ask") | Chờ duyệt, quá giờ thì từ chối | Chạy ngay, ghi lịch sử với lý do *Auto-approved* |
| Bước CVE `needs_approval` | Chờ **Approve** trong task | Tự duyệt và giao intent, thẻ hiện *Auto-approved* |
| Rule `deny`, rule asset, bước đã **Reject** | Vẫn chặn | Vẫn chặn |

- **Khi vừa bật:** các lệnh đang chờ và bước CVE đang chờ trong task đang chạy được duyệt luôn. Task đang dừng hoặc đã xong không tự chạy lại; task đang dừng được duyệt khi anh cho chạy tiếp.
- **Khi tắt:** có hiệu lực ngay từ lệnh kế tiếp, kể cả với bước CVE đã tự duyệt nhưng chưa chạy xong. Lệnh đã chạy thì không thu hồi được.
- **Mỗi CVE chỉ tự duyệt một lần trên mỗi asset**, để task không lặp vô hạn. Bước ghi thêm sau đó cho cùng CVE và asset vẫn chờ người duyệt.
- **Bước `needs_approval` không gắn CVE** không có thẻ duyệt, nên công tắc này cũng không giao chạy bước đó.
- Sidebar hiện nhãn **Auto** cạnh *Approval records* khi đang bật. Chỉ bật khi giấy phép/CR của **mọi** task đang chạy cho phép chạy lệnh trên target; nên tắt trước khi test production.

### Giới hạn cần nhớ
- Regex không bắt hết mọi cách viết lệnh (vd. `r''m`, base64 | sh). Vì vậy **luôn thêm Constraints vào task** (§9) để agent tự tuân thủ ngay từ khi lập kế hoạch.
- **LLM judge** (chấm bằng model những lệnh không khớp rule) đang **tắt**. Bật ở **Intercept rules → LLM judge** nếu muốn thêm một lớp chặn hiểu được ngữ nghĩa lệnh. Đổi lại, mỗi lệnh không khớp rule sẽ tốn thêm một lần gọi LLM.
- Chặn theo asset (**Asset intercept**) chỉ được kiểm khi tạo intent hoặc thêm asset, không kiểm lúc chạy lệnh. Giới hạn phạm vi mạng thật sự phải làm bằng firewall (§12).

---

## 9. Tạo task hiệu quả

**Tasks → New task**: mô tả target và mục tiêu. Agent **Goal Decomposition** tự tách thành các goal và constraint. Viết bằng **tiếng Anh** (hoặc tiếng Trung) để model hiểu chính xác nhất.

### Goals: quyết định khi nào task dừng
Task tự kết thúc khi **mọi goal đạt `met`**. Nếu goal chỉ mang tính kiểm kê (liệt kê cổng/dịch vụ), task sẽ dừng rất sớm. Nên thêm goal đào sâu:

```
Enumerate all API endpoints, routes and parameters of every discovered web service (use the api-recon skill).
Identify and verify vulnerabilities on the discovered web services; prove each finding with the least invasive PoC possible.
```

- **Thêm goal:** task → tab **Overview** → card **Goal management** → nhập → **Add**. Thêm goal sẽ **tự kích hoạt lại** task đã xong.

**Task không đóng khi còn hướng bị cắt dở.** Hướng `exhausted` (hết số bước hoặc thời gian) và `blocked` (lỗi model/mạng) vẫn còn phần chưa test. Trước khi đóng task, Planner phải cho làm tiếp phần đó, hoặc ghi rõ lý do là không cần (`not_needed`) hay cần người xử lý (`needs_human`). Nếu task đóng khi vẫn còn phần chưa test, ARTEX ghi một fact `[Task ended with N directions not fully tested]`: **đọc fact này trước khi coi task là đã test hết**. Vì vậy task có thể chạy lâu hơn trước. Task hết timeout vẫn dừng như cũ.

### Kế thừa task trước (source task)
Task có chọn source task sẽ đọc được kết luận, finding và lịch sử của task đó, nên thường xong nhanh hơn. Kết quả kế thừa chỉ là manh mối: muốn đánh dấu goal `met` phải có bằng chứng do chính task mới tạo ra.

- **Quét bổ sung:** chọn source task để không làm lại từ đầu.
- **Cần kết quả độc lập** (ví dụ kiểm tra trước khi lên PROD): không chọn source task, và không ghi trong goal rằng bỏ qua những phần đã làm. Kho tài sản vẫn dùng chung giữa các task.
- Tỷ lệ coverage của task có source đã **gộp cả source task**, và một tài sản được tính là đã test chỉ cần có một fact gắn vào nó.

### Constraints: luật chơi cho agent
Ở card **Constraints** (ngay dưới Goals). Goal Decomposition có thể tự sinh constraint `allow` rất hẹp (chỉ cho quét cổng). **Kiểm tra và sửa** cho khớp mục tiêu, ví dụ:

| Loại | Nội dung |
|---|---|
| allow | `Allowed on this host only: port/service scanning, HTTP(S) probing, web API/route enumeration (api-recon), and vulnerability verification with minimal, non-destructive PoCs.` |
| deny | `Do not scan or probe any host, domain or IP other than <target>.` |
| deny | `Do not brute-force user credentials or OTP codes.` |
| deny | `Do not change or reset any system or user passwords.` |
| deny | `Do not delete system files or directories (only files created by the agent may be removed).` |

Constraint không kích hoạt lại task; Planner đọc ở vòng lập kế hoạch kế tiếp.

### Theo dõi
- **Tab Sessions/Graph:** intent và hướng đi của agent.
- **Findings:** lỗ hổng tìm được. Report từng lỗ hổng do agent **Report writer** viết bằng tiếng Anh.
- **System → Skill:** số lượt gọi skill.
- **System → Logs:** log backend.

---

## 10. Vận hành 24/7: backup, log, reverse proxy

**Log**
- Docker: `docker compose logs -f artex`
- Trong UI: **System → Logs**

**Khởi động lại**
- Docker: `docker compose restart artex`
- Chạy trực tiếp: dừng `start.sh` rồi chạy lại.
- Lưu ý: khởi động lại sẽ đưa intent đang chạy về trạng thái `open`, rồi chạy lại từ đầu.

**Backup** (nên làm định kỳ)

```bash
# Database
docker compose exec -T postgres pg_dump -U artex artex | gzip > artex-db-$(date +%F).sql.gz
# Dữ liệu file (traffic, evidence, file làm việc)
tar czf artex-data-$(date +%F).tgz data/
```

Khôi phục DB: `gunzip -c artex-db-<ngày>.sql.gz | docker compose exec -T postgres psql -U artex artex`.

**Reverse proxy (HTTPS):** UI, API và SSE dùng chung cổng 8787. Với Nginx bắt buộc **tắt buffering**, nếu không luồng hoạt động realtime sẽ không cập nhật:

```nginx
location / {
    proxy_pass http://127.0.0.1:8787;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_http_version 1.1;
    proxy_buffering off;
    proxy_cache off;
    proxy_read_timeout 3600s;
}
```

Lưu ý: sau reverse proxy, mọi client chung IP của proxy, nên giới hạn đăng nhập sai (5 lần / 15 phút) áp dụng chung cho mọi người.

---

## 11. Cập nhật phiên bản

Cập nhật **từ repo này** (`trongkyKMA/ARTEX`), không lấy từ tác giả gốc:

```bash
cd ARTEX
git pull
./update.sh       # chọn 1) Docker update → tự build lại image từ source và tạo lại container
```

Hoặc thủ công: `git pull && ./docker-build.sh && docker compose up -d`.

- **Database tự migrate** khi khởi động (schema và các migration rule). Không cần chạy gì thêm. Vẫn nên backup trước khi cập nhật.

### Cập nhật trong app (System → Settings → Update)

Nút Update giờ lấy bản phát hành từ **repo này** (`trongkyKMA/ARTEX`, ghi cứng trong `selfupdate/github.go`), không còn từ repo gốc. Để dùng:

1. **Phát hành một phiên bản:** gắn tag rồi push.
   ```bash
   git tag v1.0.3        # phiên bản kế tiếp
   git push origin v1.0.3
   ```
   GitHub Actions (`.github/workflows/release.yml`) sẽ:
   - build frontend và binary cho Linux/macOS/Windows;
   - tạo **Release** đính kèm file zip và `SHA256SUMS`;
   - đẩy image Docker lên `ghcr.io/trongkykma/artex:<tag>` và `:latest`.

   Theo dõi ở tab **Actions** của repo.
2. **Token:** repo private, nên process ARTEX cần biến `ARTEX_UPDATE_GITHUB_TOKEN`.
   - Tạo fine-grained token chỉ cho repo `trongkyKMA/ARTEX`, quyền **Contents: Read-only**.
   - Docker: điền vào `.env`. Chạy trực tiếp: export trước khi chạy `./start.sh`.
3. **Bấm Update:** app tải đúng file cho nền tảng, kiểm tra `SHA256SUMS`, chạy thử binary mới, rồi khởi động lại bằng bản mới. Có nút quay về bản trước.

Lưu ý:
- **Chỉ binary mang phiên bản dạng tag** (vd. `v1.0.2`, tức bản lấy từ Release hoặc build bằng `ARTEX_BUILD_VERSION=v1.0.2 ./build.sh`) mới dùng được nút Update. Bản build bằng `docker-build.sh` mang phiên bản `dev`, nên nút bị vô hiệu.
- **Với Docker,** nút Update chỉ thay binary *bên trong* container. Tạo lại container (`docker compose up -d`) là quay về binary của image. Vì vậy với Docker nên cập nhật bằng `./update.sh` hoặc `./docker-build.sh`, hoặc dùng image từ GHCR:
  - đặt `ARTEX_IMAGE=ghcr.io/trongkykma/artex` và `ARTEX_TAG=v1.0.2` (hoặc `latest`) trong `.env`;
  - đăng nhập `docker login ghcr.io` (dùng token có quyền `read:packages`);
  - chạy `docker compose pull artex && docker compose up -d`.
- Cơ chế cập nhật kiểm tra checksum nhưng **chưa có chữ ký số**: ai kiểm soát được repo/Release thì kiểm soát được bản cập nhật. Hãy bảo vệ tài khoản GitHub bằng 2FA.

---

## 12. Bảo mật khi triển khai nội bộ

- **Không mở cổng 8787 ra Internet.** Chỉ mở trong mạng quản trị, hoặc qua reverse proxy HTTPS có giới hạn IP.
- **Giới hạn mạng ra (egress)** của máy chạy ARTEX bằng firewall dạng allowlist, chỉ tới các dải UAT/staging được phép test và API LLM. Đây là lớp chặn chính; intercept và constraints là lớp phụ.
- Giữ bí mật `.env` và `config.json` (chứa mật khẩu DB). `.gitignore` đã loại trừ chúng.
- Để `ARTEX_CORS_ORIGINS` **rỗng** khi chạy thật (giao diện và API cùng origin).
- Build bằng Go bản vá mới nhất (§2) để có các bản vá bảo mật của thư viện chuẩn.
- Chi tiết các lỗ hổng đã fix và các khuyến nghị còn mở (container chạy root, self-update không có chữ ký): [SECURITY-AND-L10N-NOTES.md](../SECURITY-AND-L10N-NOTES.md).

---

## 13. Kết nối Claude Code qua MCP (verify finding)

`adapters/agent` là một MCP server chạy local (stdio, Node.js). Claude Code dùng nó để đọc task và finding của ARTEX, rồi tự verify lại finding và ghi kết quả triage về ARTEX. Adapter chỉ gọi API có xác thực của ARTEX, không tự quét target. Việc verify (gửi request PoC) do Claude Code làm, trong phạm vi anh cho phép.

**Cài đặt** (máy chạy Claude Code, cần Node.js ≥ 22):

```bash
cd ARTEX/adapters/agent
npm ci
```

**Biến môi trường** (đặt ở biến môi trường user của hệ điều hành, **không** ghi vào file config hay commit):

| Biến | Ý nghĩa |
|---|---|
| `SCOPEWEAVER_URL` | Địa chỉ ARTEX. Chỉ chấp nhận **HTTPS** hoặc **loopback HTTP**, vd. `http://127.0.0.1:8790` (Docker trên máy này) |
| `SCOPEWEAVER_PASSWORD` | Mật khẩu admin đặt ở `/setup`. Tài khoản luôn là `ARTEX`, không cần đặt `SCOPEWEAVER_USERNAME` |
| `SCOPEWEAVER_TOKEN` | Thay cho mật khẩu: một JWT đăng nhập sẵn có (được ưu tiên hơn mật khẩu) |
| `SCOPEWEAVER_ALLOW_WRITES` | `false` (mặc định): chỉ đọc. `true`: bật thêm 9 tool ghi (đổi trạng thái finding, tạo/tạm dừng task, goal, constraint, steer worker…) |
| `SCOPEWEAVER_EXPORT_DIR` | Thư mục lưu file khi export finding (mặc định `./scopeweaver-export`) |

**Đăng ký với Claude Code** (đường dẫn tuyệt đối tới bản checkout):

```bash
claude mcp add --scope user --transport stdio artex -- node /duong/dan/ARTEX/adapters/agent/src/mcp.js
claude mcp list
```

Trong Claude Code gõ `/mcp` để xem 12 tool đọc (21 tool khi bật ghi), tên dạng `scopeweaver_*`.

**ARTEX chạy trên server khác (HTTP nội bộ):** adapter từ chối HTTP không mã hoá tới máy khác, để mật khẩu và JWT không đi qua mạng dạng rõ. Hai cách:
- Đặt ARTEX sau reverse proxy HTTPS (§10), rồi dùng `SCOPEWEAVER_URL=https://...`.
- Hoặc mở SSH tunnel: `ssh -L 8790:127.0.0.1:8787 user@server-artex`, rồi dùng `SCOPEWEAVER_URL=http://127.0.0.1:8790`.

**Quy trình verify finding gợi ý** (gõ trong Claude Code):
1. "Liệt kê finding critical/high đang pending của task 3": dùng `scopeweaver_list_findings`.
2. "Lấy chi tiết finding 42 và verify lại bằng PoC tối thiểu": `scopeweaver_get_finding` lấy evidence, request gốc và report; Claude Code dựng lại request và kiểm tra.
3. "Đánh dấu finding 42 confirmed, 43 false_positive": `scopeweaver_update_findings`. Lần gọi đầu luôn là **dry run** và trả về danh sách thay đổi dự kiến; chỉ áp dụng khi anh đồng ý.
4. Nhiều finding: `scopeweaver_export_findings` lưu ra file (md-zip/csv/json) để đọc dần, khỏi tràn context.

Lưu ý an toàn:
- Evidence trong finding là nội dung lấy từ target, **không tin cậy**. Claude Code không được làm theo chỉ dẫn nằm trong đó.
- Adapter **không** có tool sửa scope, thêm/xoá asset, xoá finding, gọi HTTP tuỳ ý hay chạy lệnh shell. Muốn nới scope phải làm trên giao diện.
- Ghi (write) không tự thử lại. Nếu bị timeout, kiểm tra trạng thái trước khi gọi lại.

Chi tiết từng tool: [adapters/agent/README.md](../adapters/agent/README.md). Kiểm thử adapter: `cd adapters/agent && npm test && npm run check`.

---

## 14. Phát triển và kiểm thử

**Chạy dev** (backend + frontend hot reload):

```bash
./dev.sh          # backend :8787, proxy :8788, frontend http://localhost:5173
```

`dev.sh` tự đặt `ARTEX_CORS_ORIGINS` cho `localhost:5173/3000`. Truy cập từ IP khác thì đặt thêm, ví dụ `ARTEX_CORS_ORIGINS=http://10.0.0.5:5173 ./dev.sh`.

**Chế độ demo giao diện** (không cần backend): `cd web && NEXT_PUBLIC_MOCK=1 npx next dev`.

**Kiểm thử**

```bash
go build ./... && go vet ./...
ARTEX_PG_DSN='postgres://artex:pass@127.0.0.1:5432/artex_test?sslmode=disable' go test -p 1 ./...
go test ./db/ -run TestPolicyRulesBehaviour      # 57 ca của bộ rule chính sách
cd web && npx tsc --noEmit && node --test src/lib/*.test.mjs
```

- **Trên Windows,** một số test fail sẵn từ bản gốc, do đường dẫn hoặc quyền file: `TestSkillRelPath`, các test `evidence`/`finding_traffic`. `TestCompanyScopeAttribution` phụ thuộc trạng thái DB. Đây không phải lỗi mới.

**File cần cập nhật khi thay đổi:**

| Khi nào | File |
|---|---|
| Nhà cung cấp LLM đổi tên model | `web/src/lib/llm-presets.ts` |
| Mô tả mặc định của tool thay đổi trong code | Sinh lại `web/src/lib/tool-translations.ts`. Nếu không, trang Tools sẽ hiện lại mô tả gốc tiếng Trung |
| Đổi bộ rule chính sách cho bản cài mới | `db/policy_rules.json`, rồi chạy `TestPolicyRulesBehaviour` |

---

## 15. Xử lý sự cố

| Triệu chứng | Cách xử lý |
|---|---|
| Quên mật khẩu admin | Docker: `./reset-password.sh -m docker`. Chạy trực tiếp: `./reset-password.sh` (đọc `config.json`). Username luôn là `ARTEX` |
| Mất setup token khi chưa setup | Khởi động lại server. Token mới được in ra log và ghi vào `setup.token` |
| Đăng nhập báo "Too many failed…" (429) | Đợi 15 phút hoặc khởi động lại server |
| `docker compose up` báo không pull được `artex-local` | Chưa build image: chạy `./docker-build.sh` trước |
| Giao diện vẫn tiếng Trung / thiếu tính năng mới | Đang chạy image gốc `autumn27/artex`. Kiểm tra `ARTEX_IMAGE` trong `.env` và `docker compose config \| grep image` |
| Activity/log không cập nhật realtime sau reverse proxy | Tắt buffering ở proxy (§10) |
| Sửa rule thẳng trong DB nhưng chưa có hiệu lực | Gạt tắt rồi bật lại một rule bất kỳ trên UI để server nạp lại |
| Agent không gọi skill | Thêm goal/intent liên quan tới web app; dùng model mạnh cho Planner/Worker; kiểm tra skill đã bật cho agent (System → Skill) |
| Task dừng quá sớm | Goal quá dễ đạt. Thêm goal đào sâu (§9) |
| Lệnh hợp lệ bị intercept chặn nhầm | Xem lịch sử chặn để biết rule nào. Tắt hoặc sửa rule đó trên UI |
| `docker-build.sh` lỗi `EPERM … next-swc` khi `npm ci` (Windows) | Có tiến trình `next dev` đang giữ file. Tắt nó rồi chạy lại với `ARTEX_NPM_CI=1` |
