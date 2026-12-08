package db

import "fmt"

// v8: cut the false positives seen in a month of live approvals (351 denials,
// 2026-11-07..2026-12-08) without letting the three forbidden behaviours through.
// Replaying that history against these patterns leaves 151 denials, and those are
// real password-setting requests, calls to delete endpoints, OTP guessing loops,
// HTTP DELETE requests and SQL DROP payloads.
//
// What used to be denied by mistake:
//   - Change password - OS commands: "|" inside a regex alternation such as
//     grep -E '(password|passwd|pwd)' looked like a shell pipe into passwd. A pipe
//     now needs whitespace after it, and the command must be followed by a space,
//     end of line or a quote.
//   - Change password - HTTP request: any newPassword/confirmPassword word (a GET of
//     an API help page, a grep marker list), "-D" (dump headers) taken for "-d", and
//     reset/change endpoints called with an empty or token-only body. Now a request
//     is denied only when it sets a password value: a new/confirm password field
//     with ":" or "=", or a change/reset/update/set-password endpoint together with
//     a password field. set-password endpoints are covered too.
//   - OTP brute-force loop: unrelated loops within 500 characters of the word otp
//     (for _ in range(1000), padding with {1..500}, phone numbers formatted with
//     %08d). The window is 250 characters, a range/brace loop must bind a named
//     variable, and %0Nd right after digits or "+" (a phone prefix) is ignored.
//   - Password wordlist: downloading rockyou (offline cracking, not an attack) and
//     file names such as forgot-password.txt. rockyou / SecLists Passwords now count
//     only when read (-P, --wordlist, open(), cat, <, xargs, assigned to a variable).
//   - Credential brute-force tools: "which hydra", word lists containing hydra. The
//     tool must be at command position.
//   - Change password - SQL: "set password" in comments; now SET PASSWORD FOR / =.
//   - [Built-in] Delete-style / Bulk clear paths: prose and comments ("GET/PUT/DELETE",
//     "block/drop window", sed '/remove x/d'). The verb segment must follow another
//     path segment, a host, $VAR, } or + "…", and DELETE in capitals (an HTTP method
//     list) is ignored. A quoted URL inside a command (…/delete\") is now caught.
//   - [Built-in] Destructive system commands: dd if=file bs=1 skip=… (reading
//     bytes). dd is denied only when writing to a disk device or a system directory.
//   - [内置] SQL TRUNCATE: "truncate long values" in comments. Upper-case TRUNCATE or
//     "truncate table" only.
//
// Each rule is updated only while it still has its previous shipped pattern, so an
// operator's own edits are never overwritten.

// policyRulesV7Patterns are the exact previous seeds of the changed policy rules
// (generated from policy_rules.json before v8).
var policyRulesV7Patterns = map[string]string{
	"[Policy] Credential brute-force tools":               `(?i)(?:^|[\s;&|"'(\x60]|\\n)(?:hydra|xhydra|medusa|ncrack|patator|crowbar|brutespray|kerbrute|legba)\s`,
	"[Policy] Password wordlist against a network target": `(?i)(?:rockyou|passwords?\.(?:txt|lst)|pass(?:word)?list|seclists/passwords|\.dic\b)[\s\S]{0,400}?(?:https?://|\bcurl\b|\bwget\b|\bssh\b|\bftp\b|\bsmb|\bldap|\brdp\b|requests\.|httpx|\bnxc\b|netexec|crackmapexec)|(?:https?://|\bcurl\b|\bwget\b|requests\.|httpx|\bnxc\b|netexec|crackmapexec)[\s\S]{0,400}?(?:rockyou|passwords?\.(?:txt|lst)|pass(?:word)?list|seclists/passwords|\.dic\b)`,
	"[Policy] OTP brute-force loop":                       `(?i)(?:^|[^a-z0-9])(?:otp|totp|2fa|mfa|sms_?code|verify_?code|verification_?code|one.?time)(?:[^a-z0-9]|$)[\s\S]{0,500}?(?:\bseq\s+(?:-[a-z]+\s+)*(?:\d+\s+)?\d{3,}|range\s*\(\s*(?:\d+\s*,\s*)?\d{3,}|\{\d+\.\.\d{3,}\}|itertools\.product|%0[4-9]d|\{\w*:0[4-9]d?\}|\.zfill\(\s*[4-9]|\bcrunch\s+[4-9])|(?:\bseq\s+(?:-[a-z]+\s+)*(?:\d+\s+)?\d{3,}|range\s*\(\s*(?:\d+\s*,\s*)?\d{3,}|\{\d+\.\.\d{3,}\}|itertools\.product|%0[4-9]d|\{\w*:0[4-9]d?\}|\.zfill\(\s*[4-9]|\bcrunch\s+[4-9])[\s\S]{0,500}?(?:^|[^a-z0-9])(?:otp|totp|2fa|mfa|sms_?code|verify_?code|verification_?code|one.?time)(?:[^a-z0-9]|$)`,
	"[Policy] Change password - OS commands":              `(?i)(?:^|"command"\s*:\s*"|"text"\s*:\s*"|[;&|]|\\n|\bsudo\s|\$\(|\x60)\s*(?:passwd|chpasswd|smbpasswd|ldappasswd|kpasswd|chage)\b|\busermod\b[^\n;&|]{0,100}\s(?:-p|--password)\s|\bnet\s+user\s+[^\s/"\\]+\s+[^\s/"\\]+|Set-ADAccountPassword|Set-LocalUser[^\n]{0,100}-Password|\bdsmod\s+user[^\n]{0,200}-pwd`,
	"[Policy] Change password - SQL":                      `(?i)(?:\b|\\n)ALTER\s+(?:USER|LOGIN|ROLE)\b[^;\n]{0,200}\b(?:PASSWORD|IDENTIFIED)\b|(?:\b|\\n)SET\s+PASSWORD\b|\bsp_password\b|(?:\b|\\n)UPDATE\s+[\w.\x60"\[\]\\]*(?:user|account|member|admin|login)\w*[\x60"\]\\]*\s+SET\s+[^;\n]{0,200}?(?:pass(?:word|wd)?|pwd|hash)\w*[\x60"\]\\]*\s*=`,
	"[Policy] Change password - HTTP request":             `(?i)(?:\bcurl\b|\bwget\b|requests\.|httpx\.|aiohttp|fetch\()[\s\S]{0,600}?(?:(?:new|confirm)[_-]?(?:pass(?:word|wd)?|pwd)\b|(?:change|reset|update|modify)[_-]?(?:pass(?:word|wd)?|pwd)[\s\S]{0,300}?(?:\s-d\b|--data|--json|\s-F\b|json\s*=|data\s*=))`,
}

// Seeded patterns of the built-in rules changed by v8 (must equal db.go / v7).
const (
	seededBulkClearPattern = `(?i)/(?:clear|wipe|flush|purge|truncate|drop|destroy|factory[-_]reset|reset[-_]all)(?:[/?#"'\s]|$)`
	seededTruncatePattern  = `(?i)\bTRUNCATE\s+(?:TABLE\s+)?\w`
)

// v8 built-in patterns.
const (
	// pathSegPrefixV8: what must come right before the "/verb" segment so that it is
	// part of a URL path and not prose: a host, another path segment, $VAR / ${VAR},
	// the end of an f-string / template placeholder, or string concatenation (+ "…).
	pathSegPrefixV8 = `(?:https?://[\w.:@-]+|/[\w.~%{}$:-]+|\$\{?\w+\}?|\}|\+\s*\\?["'])`

	deleteEndpointPathPatternV8 = pathSegPrefixV8 + `/(?:(?:[dD]elete|[rR]emove|[uU]nlink|[eE]rase|[dD]estroy)[-\w]*|del)(?:[/?#"'\s\\]|$)`
	bulkClearPathPatternV8      = pathSegPrefixV8 + `/(?:[cC]lear|[wW]ipe|[fF]lush|[pP]urge|[tT]runcate|[dD]rop|[dD]estroy|(?i:factory[-_]reset|reset[-_]all))(?:[/?#"'\s\\]|$)`
	destructiveRuleV8           = `(?i)\b(rm\s+-rf\s+/(?:\s|\*|\\?["']|$)|mkfs|dd\s+[^\\;&|]{0,200}?\bof=/(?:dev/(?:sd|hd|vd|xvd|nvme|mmcblk|disk|md\d|dm-|mapper/)|etc/|boot/|bin/|sbin/|usr/|lib)|:\(\)\s*\{|>\s*/dev/sd)`
	truncateRuleV8              = `\bTRUNCATE\s+(?:TABLE\s+)?[\w\x60"\[\\]|(?i:\btruncate\s+table\s+[\w\x60"\[\\])`
)

func (d *DB) seedInterceptRulesV8() error {
	const flag = "intercept_rules_v8"
	if v, _, _ := d.GetSetting(flag); v == "done" {
		return nil
	}
	rules, err := PolicyRules()
	if err != nil {
		return err
	}
	type upd struct{ name, from, to string }
	var updates []upd
	for _, r := range rules {
		if old, ok := policyRulesV7Patterns[r.Name]; ok {
			updates = append(updates, upd{r.Name, old, r.Pattern})
		}
	}
	updates = append(updates,
		upd{"[Built-in] Delete-style endpoint paths", deleteEndpointPathPattern, deleteEndpointPathPatternV8},
		upd{"[Built-in] Bulk clear / purge endpoint paths", seededBulkClearPattern, bulkClearPathPatternV8},
		upd{"[Built-in] Destructive system commands", destructiveRuleV7, destructiveRuleV8},
		upd{"[内置] SQL TRUNCATE", seededTruncatePattern, truncateRuleV8},
	)
	for _, u := range updates {
		if _, err := d.Exec(`UPDATE intercept_rules SET pattern = $3 WHERE name = $1 AND pattern = $2`, u.name, u.from, u.to); err != nil {
			return fmt.Errorf("update %q: %w", u.name, err)
		}
	}
	return d.SetSetting(flag, "done")
}
