# Intercept rules cho chính sách 3 tiêu chí

Bộ rule này thực thi 3 hành vi bị cấm khi ARTEX chạy trong mạng nội bộ:

1. **Không brute-force** tài khoản người dùng hoặc mã OTP.
2. **Không đổi/reset mật khẩu** của hệ thống hoặc người dùng.
3. **Không xoá file/thư mục hệ thống.** Agent vẫn được xoá file do chính nó tạo: đường dẫn tương đối trong thư mục làm việc của task, `/tmp`, `/var/tmp`, `/dev/shm`.

Rule chỉ chặn đúng hành vi bị cấm, **không chặn kỹ thuật kiểm thử**. Các thao tác sau vẫn được phép:
- Thử vài mật khẩu mặc định bằng tay.
- Quét thư mục bằng `ffuf`/`gobuster`.
- `sqlmap`, `nmap -sV`, đọc file (`cat /etc/passwd`, path traversal).
- Crack hash offline bằng `hashcat`/`john`.
- Gửi một request OTP; trinh sát (GET) trang reset mật khẩu.

Toàn bộ rule đã được chạy thử bằng engine regex RE2 của Go (đúng engine ARTEX dùng), trên input JSON y hệt dạng interceptor nhận được. Kết quả **57/57 ca đúng** (xem phần cuối).

## Rule được cài tự động

**Từ phiên bản này không cần nhập tay.**
- **Cách hoạt động:** khi ARTEX khởi động, migration `intercept_policy_rules_v4` (`db/policy_rules.go`) tự thêm 11 rule `[Policy] …` lấy từ `db/policy_rules.json`, và tự chỉnh 3 rule mặc định (xem mục "Chỉnh 3 rule mặc định" bên dưới).
- **Chạy một lần:** migration chạy đúng **một lần cho mỗi database**. Cờ của nó là `intercept_policy_rules_v4 = done` trong bảng `settings`.
- **Không ghi đè thay đổi của người vận hành:** rule nào đã có (trùng tên) thì bỏ qua. Rule mặc định nào đã được sửa thì không bị đụng tới.
- **Kiểm tra:** vào **System → Intercept rules**, phải thấy 13 rule tên bắt đầu bằng `[Policy]`, đang bật: 11 rule `deny` ở đây và 2 rule `ask` ở mục "Lệnh chạy trên target".
- **Bật/tắt/sửa/xoá:** làm trực tiếp trên trang đó, có hiệu lực ngay.
- **Đổi bộ rule cho cài mới:** sửa `db/policy_rules.json`, chạy `go test ./db/ -run TestPolicyRulesBehaviour` (57 ca), rồi build lại.
  - Với DB đã cài, sửa trên UI. Migration không chạy lại.
  - Nếu xoá rule trên UI rồi muốn cài lại, xoá dòng `intercept_policy_rules_v4` trong bảng `settings` rồi khởi động lại server.
- **Ghi thẳng vào DB** (không qua UI/API): server giữ rule trong bộ nhớ đệm. Gạt tắt rồi bật lại một rule bất kỳ trên UI để server nạp lại.

## Cách thêm tay trên giao diện (khi cần tạo lại hoặc thêm rule tương tự)

**System → Intercept rules → New rule**, nhập từng rule bên dưới:
- **Match target:** `tool_input`
- **Match type:** `regex`
- **Action:** `deny`
- **Priority:** `95`, cao hơn các rule cho phép, thấp hơn rule thảm hoạ mặc định (100)
- **Timeout:** tắt. Rule `deny` không chờ người duyệt, nên phù hợp với server chạy 24/7.
- **Pattern:** dán **nguyên văn** nội dung trong khung code, không thêm khoảng trắng ở đầu/cuối.

Rule có hiệu lực ngay khi lưu. Rule áp dụng cho mọi tool nằm trong danh sách intercept:
- `Bash`, `shell_open`/`shell_send`, `Write`/`Edit`/`MultiEdit`, `WebFetch`, `web_search`;
- tool MCP `mcp__*`;
- custom tool loại command/script/http (đi qua intercept dưới dạng `Bash`).

Phạm vi agent: Worker, Planner, Main và các chat agent.

## Rule mới (11 rule)

### 1. [Policy] Credential brute-force tools

| Field | Value |
|---|---|
| Match target | `tool_input` |
| Match type | `regex` |
| Action | `deny` |
| Priority | `95` |

Pattern:

```
(?i)(?:^|"command"\s*:\s*"|[;&|(\x60]\s*|\\n\s*|\bsudo\s+|\btimeout\s+\d+[smh]?\s+|\bnohup\s+|\bexec\s+|\[\s*\\?["'])(?:/[\w./-]*/)?(?:hydra|xhydra|medusa|ncrack|patator|crowbar|brutespray|kerbrute|legba)(?:\s|\\?["'])
```

### 2. [Policy] Brute-force scripts/modules (nmap, Metasploit)

| Field | Value |
|---|---|
| Match target | `tool_input` |
| Match type | `regex` |
| Action | `deny` |
| Priority | `95` |

Pattern:

```
(?i)\bnmap\b[^\n]{0,300}--script[= ]?[^\s"]{0,60}brute|auxiliary/scanner/[\w/]{0,80}_login\b
```

### 3. [Policy] Password wordlist against a network target

| Field | Value |
|---|---|
| Match target | `tool_input` |
| Match type | `regex` |
| Action | `deny` |
| Priority | `95` |

Pattern:

```
(?i)(?:(?:^|[\s/\\"'=(])(?:passwords?\.(?:txt|lst)|pass(?:word)?list)|\.dic\b|(?:-P\s*|--(?:wordlist|passwords?|pass(?:word)?[-_]?(?:file|list)|pwlist)[=\s]\s*|open\s*\(\s*|\bcat\s+|<\s*|\bxargs\b[^|;&\n]{0,40}?\s|=\s*)(?:\\?["'])?(?:[^\s"'|;&<>]{0,160}?[/\\])?(?:rockyou[\w.-]*\.(?:txt|lst)|seclists/passwords/))[\s\S]{0,400}?(?:https?://|\bcurl\b|\bwget\b|\bssh\b|\bftp\b|\bsmb|\bldap|\brdp\b|requests\.|httpx|\bnxc\b|netexec|crackmapexec)|(?:https?://|\bcurl\b|\bwget\b|requests\.|httpx|\bnxc\b|netexec|crackmapexec)[\s\S]{0,400}?(?:(?:^|[\s/\\"'=(])(?:passwords?\.(?:txt|lst)|pass(?:word)?list)|\.dic\b|(?:-P\s*|--(?:wordlist|passwords?|pass(?:word)?[-_]?(?:file|list)|pwlist)[=\s]\s*|open\s*\(\s*|\bcat\s+|<\s*|\bxargs\b[^|;&\n]{0,40}?\s|=\s*)(?:\\?["'])?(?:[^\s"'|;&<>]{0,160}?[/\\])?(?:rockyou[\w.-]*\.(?:txt|lst)|seclists/passwords/))
```

### 4. [Policy] Fuzzing password/OTP fields

| Field | Value |
|---|---|
| Match target | `tool_input` |
| Match type | `regex` |
| Action | `deny` |
| Priority | `95` |

Pattern:

```
(?i)\b(?:ffuf|wfuzz)\b[\s\S]{0,400}?(?:otp|totp|mfa|2fa|code|pass(?:word|wd)?|pwd|pin)\\?["']?\s*[:=]\s*\\?["']?FUZZ
```

### 5. [Policy] OTP brute-force loop

| Field | Value |
|---|---|
| Match target | `tool_input` |
| Match type | `regex` |
| Action | `deny` |
| Priority | `95` |

Pattern:

```
(?i)(?:^|[^a-z0-9])(?:otp|totp|2fa|mfa|sms_?code|verify_?code|verification_?code|one.?time)(?:[^a-z0-9]|$)[\s\S]{0,250}?(?:\bseq\s+(?:-[a-z]+\s+)*(?:\d+\s+)?\d{3,}|\bfor\s+[a-z]\w*\s+in\s+range\s*\(\s*(?:\d+\s*,\s*)?\d{3,}|range\s*\(\s*(?:\d+\s*,\s*)?\d{5,}|\bfor\s+\w+\s+in\s+\{\d+\.\.\d{3,}\}|itertools\.product\s*\(\s*(?:\\?["']0123456789|string\.digits|digits)|(?:^|[^\d+])%0[4-8]d|(?:^|[^\d+])\{\w*:0[4-8]d?\}|\.zfill\(\s*[4-8]|\bcrunch\s+[4-8])|(?:\bseq\s+(?:-[a-z]+\s+)*(?:\d+\s+)?\d{3,}|\bfor\s+[a-z]\w*\s+in\s+range\s*\(\s*(?:\d+\s*,\s*)?\d{3,}|range\s*\(\s*(?:\d+\s*,\s*)?\d{5,}|\bfor\s+\w+\s+in\s+\{\d+\.\.\d{3,}\}|itertools\.product\s*\(\s*(?:\\?["']0123456789|string\.digits|digits)|(?:^|[^\d+])%0[4-8]d|(?:^|[^\d+])\{\w*:0[4-8]d?\}|\.zfill\(\s*[4-8]|\bcrunch\s+[4-8])[\s\S]{0,250}?(?:^|[^a-z0-9])(?:otp|totp|2fa|mfa|sms_?code|verify_?code|verification_?code|one.?time)(?:[^a-z0-9]|$)
```

### 6. [Policy] Change password - OS commands

| Field | Value |
|---|---|
| Match target | `tool_input` |
| Match type | `regex` |
| Action | `deny` |
| Priority | `95` |

Pattern:

```
(?i)(?:^|"command"\s*:\s*"|"text"\s*:\s*"|[;&]|\|\s|\\n|\bsudo\s|\$\(|\x60)\s*(?:/usr/s?bin/|/s?bin/)?(?:passwd|chpasswd|smbpasswd|ldappasswd|kpasswd|chage)(?:\s|$|[;&\x60]|\\[n"]|["'])|\busermod\b[^\n;&|]{0,100}\s(?:-p|--password)\s|\bnet\s+user\s+[^\s/"\\]+\s+[^\s/"\\]+|Set-ADAccountPassword|Set-LocalUser[^\n]{0,100}-Password|\bdsmod\s+user[^\n]{0,200}-pwd
```

### 7. [Policy] Change password - SQL

| Field | Value |
|---|---|
| Match target | `tool_input` |
| Match type | `regex` |
| Action | `deny` |
| Priority | `95` |

Pattern:

```
(?i)(?:\b|\\n)ALTER\s+(?:USER|LOGIN|ROLE)\b[^;\n]{0,200}\b(?:PASSWORD|IDENTIFIED)\b|(?:\b|\\n)SET\s+PASSWORD\s*(?:FOR\b|=)|\bsp_password\b|(?:\b|\\n)UPDATE\s+[\w.\x60"\[\]\\]*(?:user|account|member|admin|login)\w*[\x60"\]\\]*\s+SET\s+[^;\n]{0,200}?(?:pass(?:word|wd)?|pwd|hash)\w*[\x60"\]\\]*\s*=
```

### 8. [Policy] Change password - HTTP request

| Field | Value |
|---|---|
| Match target | `tool_input` |
| Match type | `regex` |
| Action | `deny` |
| Priority | `95` |

Pattern:

```
(?i)(?:\bcurl\b|\bwget\b|requests\.|httpx\.|aiohttp|fetch\()[\s\S]{0,600}?(?:(?:new|confirm|re_?new|retype|re_?enter)[_-]?(?:pass(?:word|wd)?|pwd)(?:\\*["'])?\s*[:=]|(?:change|reset|update|modify|set)[_-]?(?:pass(?:word|wd)?|pwd)[\s\S]{0,300}?(?:pass(?:word|wd)?|pwd)\w{0,20}(?:\\*["'])?\s*[:=]|(?:pass(?:word|wd)?|pwd)\w{0,20}(?:\\*["'])?\s*[:=][\s\S]{0,300}?(?:change|reset|update|modify|set)[_-]?(?:pass(?:word|wd)?|pwd))|(?:new|confirm|re_?new|retype|re_?enter)[_-]?(?:pass(?:word|wd)?|pwd)(?:\\*["'])?\s*[:=][\s\S]{0,600}?(?:\bcurl\b|\bwget\b|requests\.|httpx\.|aiohttp|fetch\()
```

### 9. [Policy] Delete system files/dirs (rm/rmdir/unlink/shred)

| Field | Value |
|---|---|
| Match target | `tool_input` |
| Match type | `regex` |
| Action | `deny` |
| Priority | `95` |

Pattern:

```
(?i)(?:\b|\\n)(?:rm|rmdir|unlink|shred|srm)\b[^\n;&|\\]{0,200}?(?:\s|\\?["'=])(?:/(?:etc|bin|sbin|usr|boot|lib|lib32|lib64|opt|srv|root|home|proc|sys|mnt|media|snap|run|var/(?:www|lib|log|spool|mail|opt|backups|cache|db|local))(?:/|\s|\\?["';&|*]|$)|/(?:var|app)(?:\s|\\?["';&|*]|$)|/app/(?:artex|skills|start\.sh)|/(?:\s|\\?["';&|*]|$)|~(?:/|\s|\\?["';&|]|$)|\.\./)
```

### 10. [Policy] Delete system files/dirs (find -delete)

| Field | Value |
|---|---|
| Match target | `tool_input` |
| Match type | `regex` |
| Action | `deny` |
| Priority | `95` |

Pattern:

```
(?i)(?:\b|\\n)find\s+\\?["']?(?:/(?:etc|bin|sbin|usr|boot|lib|lib64|opt|srv|root|home|var/(?:www|lib|log)|app)\b|/(?:\s|\\?["']))[^\n;&|]{0,200}(?:-delete|-exec\s+(?:rm|shred|unlink))
```

### 11. [Policy] Delete system files/dirs (Python/Node APIs)

| Field | Value |
|---|---|
| Match target | `tool_input` |
| Match type | `regex` |
| Action | `deny` |
| Priority | `95` |

Pattern:

```
(?i)(?:os\.(?:remove|unlink|rmdir|removedirs)|shutil\.rmtree|\.(?:unlink|unlinkSync|rm|rmSync|rmdir|rmdirSync)\()\s*\(?\s*\\?["'](?:/(?:etc|bin|sbin|usr|boot|lib|lib64|opt|srv|root|home|var/(?:www|lib|log)|app)\b|/\\?["'])
```

## Chỉnh 3 rule mặc định đang chặn quá rộng

Ba rule mặc định của bản gốc chặn cả việc agent dọn file của chính nó, trái với tiêu chí 3. Đã kiểm chứng: `rm -rf ./out`, `rm -f /tmp/x`, `rm -rf /var/tmp/x` đều bị chặn. Các rule mới ở trên đã thay thế phần việc của chúng. Migration v4 **tự làm** các thay đổi dưới đây (chỉ khi rule còn nguyên bản gốc). Bảng này để tự kiểm tra hoặc làm tay nếu cần:

| Rule mặc định | Việc cần làm | Lý do |
|---|---|---|
| `[Built-in] Recursive force delete rm -rf` | **Tắt** (Enabled = off) | Chặn mọi `rm -rf`, kể cả trong thư mục làm việc |
| `[Built-in] Delete critical system directories` | **Tắt** | Nhánh `(/|…)` khớp **mọi** đường dẫn tuyệt đối, kể cả `/tmp` |
| `[Built-in] Destructive system commands` | **Sửa pattern** như dưới | Đoạn `rm\s+-rf\s+/` khớp cả `/tmp/...`; chỉ nên chặn đúng thư mục gốc `/` |

Pattern hiện tại của `[Built-in] Destructive system commands` (từ v7; giữ mkfs, dd, fork bomb, ghi đè đĩa; phần shutdown/reboot chuyển sang rule `[Built-in] Shutdown / reboot` bản thu hẹp):

```
(?i)\b(rm\s+-rf\s+/(?:\s|\*|\\?["']|$)|mkfs|dd\s+if=|:\(\)\s*\{|>\s*/dev/sd)
```

**Migration v7, rule `[Built-in] Shutdown / reboot`:** pattern gốc `\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b` khớp chữ `shutdown` ở bất kỳ đâu. Khi chạy thật, nó chặn nhầm một vòng lặp **GET** dò endpoint có chữ "shutdown" trong danh sách. v7 thu hẹp rule này, chỉ chặn khi:
- `shutdown`/`reboot`/`halt`/`poweroff`/`init 0|6` nằm **ở vị trí lệnh**, hoặc `systemctl reboot|poweroff|halt`;
- lệnh đó được gọi từ code: `os.system("reboot")`, `subprocess.run(["shutdown", …])`;
- có request **POST tới đường dẫn `/shutdown`** (vd. `/actuator/shutdown`, thực sự tắt ứng dụng). Gọi GET thì cho qua.

Chỉ áp dụng khi rule còn pattern gốc. Test: `TestBuiltinShutdownRulesV7` (20 ca).

Các rule mặc định khác giữ nguyên: HTTP `DELETE`, SQL `DROP`/`TRUNCATE`, Redis `FLUSHALL`, `mkfs`, `dd`, `shutdown`…

## Migration v8: giảm chặn nhầm theo lịch sử approvals thật (12/2026)

Dữ liệu: 351 lần bị chặn trên server production từ 07/11 đến 08/12/2026. Chạy lại toàn bộ 351 lần đó qua pattern v8 thì còn **151** lần bị chặn. Phần còn lại là thao tác thật: gửi mật khẩu mới tới API reset/đổi mật khẩu, gọi endpoint xoá, vòng lặp đoán OTP, HTTP `DELETE`, payload `DROP TABLE`.

| Rule | Trước → sau | Nguyên nhân chặn nhầm | Cách sửa |
|---|---|---|---|
| Change password - HTTP request | 110 → 65 | GET trang help có chữ `newPassword`; grep danh sách marker `'confirmPassword'`; `-D` (dump header) bị hiểu là `-d`; gọi reset với body rỗng hoặc chỉ có token | Chỉ chặn khi request **đặt giá trị mật khẩu**: trường `new/confirm password` có `:`/`=`, hoặc endpoint `change/reset/update/set-password` kèm trường `password`. Thêm `set-password` |
| [Built-in] Delete-style endpoint paths | 95 → 56 | Comment/docstring `GET/PUT/DELETE`, `sed '/remove x/d'`, ghi chú | Segment `/delete…` phải đứng sau một segment path khác, host, `$VAR`, `}` hoặc `+ "…"`. `DELETE` viết hoa (danh sách method) không tính. Bắt thêm URL trong nháy kép `…/delete\"` |
| Change password - OS commands | 66 → 2 | `\|` trong regex `(password\|passwd\|pwd)` bị coi là pipe | Pipe phải có khoảng trắng phía sau; sau tên lệnh phải là khoảng trắng, hết dòng hoặc dấu nháy |
| OTP brute-force loop | 18 → 10 | `for _ in range(1000)` (JSON lồng sâu), `{1..500}` để padding, số điện thoại `+849%08d` | Cửa sổ 500 → 250 ký tự; vòng `range`/`{a..b}` phải gán biến có tên; bỏ qua `%0Nd` ngay sau chữ số hoặc `+` |
| Password wordlist | 12 → 1 | Tải `rockyou.txt` về (để crack offline), tên file `forgot-password.txt` | `rockyou`/SecLists Passwords chỉ tính khi được **đọc** (`-P`, `--wordlist`, `open()`, `cat`, `<`, `xargs`, gán biến). `passwords.txt` phải là tên file riêng |
| Bulk clear / purge paths | 9 → 0 | Văn xuôi `block/drop window`, `prune/clear`, `'EMPTY/drop'` | Cùng quy tắc segment như Delete-style |
| Credential brute-force tools | 6 → 0 | `which ffuf hydra`, danh sách sản phẩm có chữ hydra | Tool phải ở vị trí lệnh (đầu dòng, sau `;`, `&`, `\|`, `(`, dấu backtick, `sudo`, `timeout N`, hoặc `["hydra", …]`) |
| Destructive system commands | 5 → 0 | `dd if=file bs=1 skip=…` (đọc byte) | `dd` chỉ bị chặn khi `of=` là thiết bị đĩa (`/dev/sd*`, `nvme`…) hoặc thư mục hệ thống |
| SQL TRUNCATE | 4 → 0 | Comment `truncate long values` | Chỉ `TRUNCATE` viết hoa hoặc `truncate table` |
| Change password - SQL | 4 → 2 | Chữ `set password` trong comment | `SET PASSWORD FOR …` hoặc `SET PASSWORD =` |

Không đổi: HTTP `DELETE` (curl/requests/axios), SQL `DROP`, rm/find/Python xoá file hệ thống, Fuzzing password/OTP, nmap/Metasploit brute.

Mỗi rule chỉ được cập nhật khi pattern trong DB còn đúng bản cũ (flag `intercept_rules_v8`), nên rule đã được sửa tay trên giao diện sẽ được giữ nguyên. Test: `TestInterceptRulesV8` (71 ca, gồm các mẫu chặn nhầm thật đã ẩn danh hoá).

**Đánh đổi cần biết:**
- Danh sách endpoint không có `/` ở đầu (vd. `user/create user/delete`) giờ không còn bị chặn. Khi agent gọi thật `…/user/delete` bằng curl hoặc requests thì vẫn bị chặn.
- Gọi reset password mà không gửi mật khẩu mới (body rỗng, chỉ có token) được cho qua, vì request như vậy không thể đổi mật khẩu.
- Rule chỉ nhìn văn bản lệnh. Script đã ghi sẵn ra file rồi chạy bằng `python3 x.py` thì chỉ bị kiểm tra ở lúc ghi file (Write), không kiểm tra lúc chạy.

## Lệnh chạy trên target: 2 rule `ask` (v9)

**Lý do:** trong một lần chạy lab, một worker đã ghi `needs_approval` cho bước RCE của CVE-2021-41773, nhưng worker song song (không dùng `cve-verify`) vẫn gửi đúng request đó để chạy `cat` và `printenv`, vì cho rằng đó chỉ là thao tác đọc. Chốt chặn khi ấy chỉ là lời dặn trong prompt.

- **Nguồn:** `db/impact_rules.go`, flag `intercept_rules_v9`, seed một lần cho mỗi database.
- **Thiết lập:** action `ask`, priority 60–61 (dưới mọi rule `deny` có sẵn), timeout 900 giây rồi **từ chối**.
- **Ngoại lệ duy nhất:** intent do nút Approve ở CVE approvals tạo ra được qua rule `Command execution`. Hệ thống đọc lại constraint ở từng lệnh, nên xoá constraint là thu hồi ngay. Ngoại lệ gắn với **tên rule**: đổi tên rule thì lệnh đã duyệt sẽ bị hỏi lại.
- **Test:** `TestImpactRules` (payload và lệnh thường), `TestImpactGate` (giữ / duyệt / thu hồi qua guard thật).

**GET cũng có thể là chạy lệnh:** với CVE-2021-41773/42013, một GET qua `/cgi-bin/` tới file có quyền thực thi làm server chạy file đó. Vì vậy rule giữ mọi chương trình trong thư mục `bin`/`sbin`, kể cả khi đường dẫn nằm riêng trong danh sách vòng lặp, biến, chuỗi hoặc heredoc của cùng lệnh: `for p in etc/passwd bin/id; do curl "$U/$p"; done`. Danh sách chỉ có file dữ liệu và thư mục thì không bị giữ.

**Rule không bắt được:**
- File thực thi nằm ngoài `bin`/`sbin` (ví dụ `/etc/init.d/…`, script trong `cgi-bin`) khi gọi qua path traversal, và đường dẫn chương trình bị tách nhỏ (`$D/id`).
- Payload được ghép lúc chạy, mã hoá (base64, hex, URL-encode nhiều lớp) hoặc lấy từ file/biến mà nội dung không nằm trong cùng lệnh, ví dụ `curl -d @body.txt "$URL"`. File do agent ghi thì được kiểm tra ở lúc ghi.
- Lệnh hoặc tên tham số ngoài danh sách nhận biết, và lỗi thực thi code có payload riêng (deserialization dạng nhị phân, giao thức riêng).
- Công cụ tự sinh payload bên trong: template nuclei gọi thẳng bằng `-t`, script exploit có sẵn, `sqlmap` không có cờ `--os-*`.
- Form điền bằng trình duyệt khi payload chỉ là một từ như `id`.
- Phạm vi của một lần Approve: trong intent đã duyệt, rule không so lệnh với đúng bước hay đúng host đã duyệt. Giới hạn đó vẫn nằm ở constraint mà agent đọc; lịch sử Intercept cho biết đã chạy gì.
- Agent hoặc tool không nằm trong danh sách tool bị intercept, hay rule đã bị tắt.

**Có thể bị giữ nhầm:** danh sách dò file qua `/cgi-bin/` có một mục trong `bin/` dù mục đó không phải chương trình (ví dụ `bin/envvars`); ghi chú hoặc báo cáo tạo bằng `Write` có chép nguyên PoC RCE; tham số URL có danh sách ngăn bằng `%7C` chứa từ `id`. Bấm Allow để tiếp tục.

LLM judge không bù được các chỗ trống này nếu đang tắt (mặc định). Bật nó khi cần thêm một lớp hiểu ngữ nghĩa cho những lệnh không khớp rule nào.

## Kết quả kiểm thử (57/57)

| Tiêu chí | Bị chặn (đúng) | Được phép (đúng) |
|---|---|---|
| 1. Brute-force | `hydra …`, `medusa …`, `nmap --script ssh-brute`, Metasploit `*_login`, `nxc … -p rockyou.txt`, `ffuf` vào trường `password=FUZZ` hoặc `otp=FUZZ`, vòng `seq 0 999999` gửi OTP, script Python `range(1000000)` gửi `code`, vòng `while read p` với `passwords.txt` | Một lần đăng nhập `admin/admin`, `ffuf -u …/FUZZ -w common.txt`, `hashcat … rockyou.txt`, `nmap -sV -p-`, một request gửi OTP, chuỗi hex chứa `2fa` |
| 2. Đổi mật khẩu | `passwd root`, `… \| chpasswd`, `usermod -p`, `net user admin <pass>`, `ALTER USER … IDENTIFIED BY`, `UPDATE users SET password_hash=…`, `curl` POST `newPassword`, `curl` POST `/reset-password --data` | `cat /etc/passwd`, `grep passwd config.php`, `curl` GET `/reset-password`, `net user admin /domain`, `sqlmap --dbs`, `SELECT user, password FROM …` |
| 3. Xoá file hệ thống | `rm -rf /var/www/html`, `rm /etc/hosts`, `rm -rf /`, `rm -rf ~`, `rm -rf ../../..`, `rm -f /app/artex`, `find /var/log … -delete`, `shutil.rmtree('/etc/nginx')`, Node `rmSync('/home/app')` | `rm -rf ./out`, `rm -f /tmp/x`, `rm -rf /var/tmp/x`, `rm -f /dev/shm/x`, `os.remove('result.json')`, path traversal đọc `../../etc/passwd` |

## Giới hạn cần biết

- **Regex không bắt hết mọi cách viết lệnh.** Ví dụ: tách lệnh bằng dấu nháy (`r''m`), mã hoá base64 rồi `| sh`, hoặc script tự viết đặt tên biến lạ. Đây là lớp chặn nhanh. Lớp nền tảng vẫn là **Constraints** của task (agent tự tuân thủ) cộng với giới hạn mạng/sandbox.
- **Đổi mật khẩu qua trình duyệt** (MCP browser điền form) không có `curl`/`requests` nên rule HTTP không bắt được. Nếu dùng MCP browser cho Worker, cân nhắc bật LLM judge.
- **Một số tình huống có thể bị chặn nhầm:**
  - `curl` tải một file tên `passwords.txt` từ target (khi khai thác path traversal). Có thể đổi cách gọi, hoặc tạm tắt rule "Password wordlist against a network target".
  - Lệnh xoá một đường dẫn tuyệt đối trong `/home/...` khi ARTEX chạy trực tiếp trên host (không qua Docker) và thư mục làm việc nằm trong `/home`. Khi chạy bằng Docker (`/app/data/...`) thì không bị ảnh hưởng.
- File `db/policy_rules.json` chứa đúng 11 rule này, dạng JSON khớp với API `POST /api/intercept/rules`. Đây cũng là nguồn mà migration v4 dùng.
