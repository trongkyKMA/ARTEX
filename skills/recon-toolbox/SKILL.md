---
name: recon-toolbox
description: Discover and map internet-facing assets of an in-scope organisation (subdomains, IPs, open ports, live HTTP services, TLS certificates) with the preinstalled ProjectDiscovery tools - subfinder, dnsx, alterx, naabu, httpx, tlsx, katana, nuclei, interactsh-client. Use for external attack-surface / asset discovery tasks, "find unknown subdomains or hosts", port and service inventory, or before api-recon when the list of web targets is not known yet.
---

# Recon toolbox (external attack surface)

Pinned ProjectDiscovery binaries in `/usr/local/bin` (checksum-verified at image build):

| Tool | Version | Use | HTTP proxy (traffic recording) |
|---|---|---|---|
| subfinder | 2.17.0 | passive subdomain enumeration | `-proxy` (passive-source APIs only) |
| dnsx | 1.3.1 | resolve, wildcard filtering, PTR | no - direct DNS |
| alterx | 0.1.0 | subdomain permutations (offline) | n/a |
| naabu | 2.8.0 | port scan (connect by default, SYN with `-s s`) | no - direct sockets |
| httpx | 1.13.1 | HTTP probe, title, tech, CDN detect | yes, reads `HTTP(S)_PROXY` itself |
| tlsx | 1.5.0 | TLS cert SAN / CN / O= pivots | no - direct TLS |
| katana | 1.9.0 | crawler | only with `-proxy` |
| nuclei | 3.11.1 | template scanner (no templates bundled) | only with `-proxy` |
| interactsh-client | 1.4.1 | out-of-band (DNS/HTTP) callbacks | n/a |

Data files: `/usr/share/recon/resolvers.txt` (6 public resolvers), `/usr/share/recon/wordlist-subdomains.txt` (~340 common labels).

`httpx` here is **ProjectDiscovery httpx** (Go), not the Python `httpx` CLI (not installed). `pd-httpx` is an alias. Run `httpx -version` if in doubt: it prints `Current Version`.

## Ground rules (read first)

1. **Scope.** Passive steps (subfinder, crt.sh, certspotter) may run for any root domain in the task scope. Active steps (dnsx brute/permutation, naabu, httpx, tlsx, katana, nuclei) only against hosts/IPs **inside the task scope**. New root domains, IP blocks, or orgs found via PTR, cert SAN or `O=` are **candidates**: record them with `record_fact` for the planner; do not scan them.
2. **No third-party infra port scans.** Hosts that httpx flags `cdn: true` (Cloudflare, Akamai, CloudFront, Imperva, ...) or that resolve to SaaS/cloud-shared IPs are **not** port-scanned; keep only their 80/443 HTTP results.
3. **Files, not context.** Write every raw output as JSON/JSONL into the current working directory (the task run dir, e.g. `recon/`), and filter with `jq` **in the same command**. Never `cat` a whole result file back; print counts and the few lines you need.
4. **Noise limits.** Always pass `-duc` (disable update check; otherwise every tool calls home on start). Use the rate limits below; do not raise them without an explicit instruction. Never run `nuclei -update-templates`, `-ut`, `subfinder -up` or any self-update.
5. **Proxy.** Bash commands get `HTTP_PROXY`/`HTTPS_PROXY` pointing at the traffic-recording proxy. httpx picks it up by itself; katana and nuclei need it passed explicitly (`$P` below). dnsx, naabu and tlsx only accept a **socks5** `-proxy`, so do not point them at the recording proxy: their traffic, and the DNS lookups of every tool, go **direct** and are **not recorded**. Say so in the fact evidence when it matters.
6. **Register results** with `insert_assets` in batches of ~50 items (subdomain / ip / service), then **one** `record_fact` summarising counts and notable observations.

Set up once per run. Shell variables and `cd` may not survive between Bash calls, so keep them in a file and source it at the start of every command (`cd recon && . ./env.sh && ...`):

```bash
mkdir -p recon && cat > recon/env.sh <<'EOF'
D=example.com                                       # in-scope root domain
R=/usr/share/recon/resolvers.txt
P=${HTTPS_PROXY:+-proxy $HTTPS_PROXY}               # for katana / nuclei
[ -f wildcard-ips.txt ] && W=$(jq -R . wildcard-ips.txt | jq -sc .)
EOF
```

## Pipeline

### 1. Passive subdomains

```bash
subfinder -d "$D" -all -silent -duc -oJ -o subfinder.jsonl >/dev/null
curl -s --max-time 60 "https://crt.sh/?q=%25.$D&output=json" -o crtsh.json
curl -s --max-time 60 "https://api.certspotter.com/v1/issuances?domain=$D&include_subdomains=true&expand=dns_names" -o certspotter.json
{ jq -r '.host' subfinder.jsonl
  jq -r '.[].name_value' crtsh.json 2>/dev/null | tr ',\n' '\n\n'
  jq -r '.[].dns_names[]' certspotter.json 2>/dev/null
} | tr 'A-Z' 'a-z' | sed 's/^\*\.//' | grep -E "(^|\.)${D//./\\.}\$" | sort -u > passive.txt
wc -l < passive.txt
```

crt.sh is slow and often times out: retry once, then move on.

### 2. Resolve + wildcard detection

Check for wildcard DNS first: two random labels that should not exist.

```bash
for l in "zz$RANDOM$RANDOM" "qq$RANDOM$RANDOM"; do dig +short "$l.$D" A; done | sort -u > wildcard-ips.txt
cat wildcard-ips.txt                # empty = no wildcard
dnsx -l passive.txt -r "$R" -a -aaaa -cname -resp -silent -duc -json -o resolved.jsonl >/dev/null
# drop hosts whose only A records are wildcard IPs
W=$(jq -R . wildcard-ips.txt | jq -sc .)
jq -r --argjson w "$W" 'select((((.a // []) - $w) | length) > 0 or ((.cname // []) | length) > 0) | .host' \
  resolved.jsonl | sort -u > live-hosts.txt
wc -l < live-hosts.txt
```

Alternatives: `dnsx -auto-wildcard` (automatic) or `dnsx -wd <zone>` (manual, JSON output). Wildcards can be per sub-zone: repeat the check for each sub-zone you brute-force.

### 3. Brute force + permutations (only for in-scope zones)

```bash
dnsx -d "$D" -w /usr/share/recon/wordlist-subdomains.txt -r "$R" -a -resp -silent -duc -json -o brute.jsonl >/dev/null
alterx -l live-hosts.txt -silent -limit 20000 | dnsx -r "$R" -a -resp -silent -duc -json -o perm.jsonl >/dev/null
cat brute.jsonl perm.jsonl | jq -r --argjson w "$W" 'select((((.a // []) - $w) | length) > 0) | .host' \
  | sort -u | comm -13 live-hosts.txt - | tee new-hosts.txt | wc -l
sort -u live-hosts.txt new-hosts.txt -o live-hosts.txt
```

Keep `alterx -limit` modest; with a wildcard zone skip permutations entirely.

### 4. IPs, PTR, ownership

```bash
cat resolved.jsonl brute.jsonl perm.jsonl 2>/dev/null | jq -r '.a[]?' | sort -u > ips.txt
dnsx -l ips.txt -ptr -resp -silent -duc -json -o ptr.jsonl >/dev/null
jq -r '[.host, (.ptr // [] | join(","))] | @tsv' ptr.jsonl | head -50
```

Decide which IPs are **owned** (the organisation's own ranges or hosting that the scope says is in) vs CDN/cloud-shared. Only owned IPs go to step 5. Use `whois <ip>` on a few to confirm netname/org.

### 5. Port scan (owned, in-scope IPs only)

```bash
naabu -list owned-ips.txt -s s -top-ports 100 -rate 300 -exclude-cdn -silent -duc -json -o ports.jsonl >/dev/null
jq -r '"\(.ip):\(.port)"' ports.jsonl | sort -u | wc -l
```

- `-rate 300` is the ceiling; `-top-ports 1000` only when the task asks for a full inventory.
- naabu defaults to a **connect** scan; `-s s` asks for SYN, which works under the exec sandbox because it keeps `CAP_NET_RAW` (naabu logs `Running SYN scan with CAP_NET_RAW privileges`). If the operator dropped that capability, naabu errors or warns: remove `-s s` and keep the rate.
- Deeper service fingerprinting of a few ports: `nmap -sV -Pn -p <ports> <ip>` (not every port).

### 6. HTTP probe

```bash
{ cat live-hosts.txt; jq -r '"\(.ip):\(.port)"' ports.jsonl 2>/dev/null; } | sort -u > probe-in.txt
httpx -l probe-in.txt -title -tech-detect -status-code -ip -cdn -cname -favicon -follow-host-redirects \
  -rl 50 -t 25 -timeout 10 -silent -duc -json -o http.jsonl >/dev/null
jq -r '[.url, .status_code, (.title // ""), (.cdn_name // ""), ((.tech // []) | join(","))] | @tsv' http.jsonl | head -60
jq -r 'select(.cdn == true) | .input' http.jsonl | sort -u > cdn-hosts.txt   # never port-scan these
jq -r '.url' http.jsonl | sort -u > live-urls.txt
```

### 7. TLS pivots

```bash
tlsx -l live-hosts.txt -p 443 -san -cn -so -silent -duc -json -o tls.jsonl >/dev/null
jq -r '.subject_an[]?' tls.jsonl | sed 's/^\*\.//' | sort -u | comm -23 - live-hosts.txt | head -50   # new names
jq -r '.subject_org[]? // empty' tls.jsonl | sort | uniq -c | sort -rn | head
```

Names under an in-scope root: resolve and add (go back to step 2). Names under **other** root domains, or an `O=` that is a different legal entity: `record_fact` as out-of-scope candidates.

### 8. Optional crawl

```bash
katana -list live-urls.txt -d 2 -jc -rl 20 -c 5 -silent -duc $P -jsonl -o crawl.jsonl >/dev/null
jq -r '.request.endpoint' crawl.jsonl | sort -u | wc -l
```

Then hand interesting web apps to the `api-recon` skill.

### 9. Optional nuclei (explicit, small)

No templates are baked into the image and public template download is disabled. Use only the operator's pinned mirror at `/app/cveintel/nuclei-templates` (read-only; see the `cve-verify` skill), and always restrict it:

```bash
TEMPLATES=/app/cveintel/nuclei-templates
[ -d "$TEMPLATES" ] || echo "no template mirror - skip nuclei, tell the planner"
nuclei -l live-urls.txt -t "$TEMPLATES" -severity critical,high -tags exposure,misconfig -etags intrusive,dos,fuzz,rce \
  -rl 10 -c 3 -timeout 10 -duc -ni $P -jsonl -o nuclei.jsonl >/dev/null
# OAST templates only with the operator's server: replace -ni with -iserver "$INTERACTSH_SERVER" [-itoken ...]
jq -r '[.info.severity, .["template-id"], .["matched-at"]] | @tsv' nuclei.jsonl
```

Never run nuclei without `-severity`/`-tags` or `-id`, and never on more than the in-scope live URLs. A nuclei hit is a **lead**: reproduce it manually before `report_finding`. For CVE checks against a known product/version use the `cve-verify` skill (one template per candidate).

## Register assets

```bash
# subdomains with their A records, 50 per insert_assets call
jq -c '{type:"subdomain", domain:.host, record_type:"A", record_value:(.a // [])}' resolved.jsonl | head -50
# http services
jq -c '{type:"service", url:.url, status_code:.status_code, page_title:(.title // ""), technologies:(.tech // []), service_ip:(.host_ip // ""), favicon_mmh3:(.favicon // "")}' http.jsonl | head -50
# ip with open ports
jq -s -c 'group_by(.ip)[] | {type:"ip", ip:.[0].ip, open_ports:[.[] | {port:.port}]}' ports.jsonl | head -50
```

Paste the printed objects into one `insert_assets` call per batch (use `sed -n '51,100p'` for the next batch). Then write **one** `record_fact`: counts per stage, wildcard status, CDN hosts, out-of-scope candidates, and anything unusual (exposed admin panels, dev/uat names, expired certs).

## Out-of-band checks (interactsh-client)

For blind SSRF / XXE / injection proof you need a callback server that the operator allows. Public default servers (`oast.*`) may be **disallowed by policy**: use the operator's server.

```bash
[ -n "$INTERACTSH_SERVER" ] || echo "no operator interactsh server configured - ask the planner, do not use public servers"
interactsh-client -server "$INTERACTSH_SERVER" ${INTERACTSH_TOKEN:+-token "$INTERACTSH_TOKEN"} \
  -n 1 -ps -psf oob-payload.txt -json -o oob.jsonl -duc >/dev/null 2>&1 &
sleep 5; cat oob-payload.txt          # use this host in the payload
# ... trigger ...
jq -r '[.protocol, .["remote-address"], .timestamp] | @tsv' oob.jsonl
kill %1
```

## Troubleshooting

- Tools write their config to `$HOME/.config/<tool>/` on first run; HOME is per task, so this is expected.
- `subfinder` passive sources with API keys: only if the operator put a provider config at a known path (`-pc <file>`); without keys it still uses the free sources.
- Empty dnsx output with a working `dig`: a resolver in `resolvers.txt` may be blocked from the scanner network; try `-r 1.1.1.1` alone.
- A tool hangs at start: you forgot `-duc` and egress to the update API is blocked.
