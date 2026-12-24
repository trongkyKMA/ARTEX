package db

import "fmt"

// Impact rules (v9): hold commands that would run something ON THE TARGET until a
// person approves them.
//
// Why: cve-verify stops impactful (tier-3) steps at needs_approval, but that is
// prompt text and binds only the agent that loaded the skill. In a lab run a
// parallel worker on another intent sent the very same RCE request, reasoning that
// `cat` and `printenv` are "pure reads". These rules hold such calls for every
// agent, whatever it was told.
//
// They are ordinary "ask" rules (System -> Intercept rules): the call waits on the
// approvals page and is denied when nobody answers in time. They rank below every
// shipped deny rule, so a forbidden command is still denied, never offered.
//
//   - ImpactExecRule: command/code execution payloads. The one intent dispatched by
//     a human CVE approval passes this rule (guard.applyIntercept), so an approved
//     step is not asked for twice.
//   - ImpactShellRule: reverse shells, file writes, exploit frameworks, remote-exec
//     tools. Always held per command: a CVE approval never covers these.
//
// Patterns see the JSON-encoded tool input: a double quote is \" and a newline is \n
// (two characters each). They recognise payload shapes, not intent; what they cannot
// see is listed in docs/intercept-policy-rules.md.
const (
	ImpactExecRule  = "[Policy] Command execution on the target (needs approval)"
	ImpactShellRule = "[Policy] Remote shell, file write or lateral tool (needs approval)"

	impactAskTimeoutSeconds = 900
	impactRulesSettingV9    = "intercept_rules_v9"
)

const (
	// Commands typically injected as proof. "Harmless" ones are the point.
	impCmd = `(?:id|whoami|uname|hostname|cat|ls|pwd|ps|env|printenv|ifconfig|ipconfig|netstat|sleep|ping|nslookup|dig|curl|wget|echo|expr|touch|(?:ba|da|z)?sh|nc|ncat|python3?|perl|ruby|powershell|cmd(?:\.exe)?|systeminfo|busybox)`
	// What may follow the command name; "=" is absent on purpose (Cookie: a=1; id=5).
	impEnd = `(?:\s|\+|\$\{?IFS|%(?:20|09|0a|0d|3b|7c|26|60|29|22|27|23)|[;|&\x60)"'\\<#]|$)`
	// Something in the same call that can reach a target.
	impNet = `(?:\bcurl\b|\bwget\b|\bffuf\b|\brequests\b|\bhttpx\b|\baiohttp\b|\burllib|http\.client|\bsocket\b|\bfetch\(|https?://|HTTP/1\.[01])`
	// curl-style options that carry request data.
	impData = `(?:\s-[dFHAb]|--data[\w-]*|--json|--form[\w-]*|--header|--user-agent|--referer|--cookie)[\s=]*\$?`
	// Parameter names used by web shells and debug endpoints.
	impParam = `(?:cmd|exec|command|execute|shell)`

	// 1. Path traversal to a program (CVE-2021-41773 / 42013 and IIS cousins). Reading
	//    a file the same way (/etc/passwd) does not match.
	impTraversal = `(?:%2e|%%32%65|%252e|%c0%ae|%u002e)(?:[^;|&\\]|\\")*?bin(?:/|%2f|%252f)(?:(?:ba|da|z|k|c|a)?sh|env|printenv|id|whoami|uname|hostname|cat|ls|ps|date|echo|perl|python3?|php)\b` +
		`|cgi-bin/[^\s"';|&\\]*\.\.[^\s"';|&\\]*/bin/\w` +
		`|cmd\.exe\?/c` +
		// any other program in a bin directory (/usr/sbin/reboot, /opt/app/bin/x)
		`|` + impDotDot + `[^\s"';|&\\]*(?:/|%2f)s?bin(?:/|%2f)\w`
	impDotDot = `(?:%2e|%%32%65|%252e|%c0%ae|%u002e)`
	// 1b. The same traversal with the program kept apart from the URL, as in
	//     for p in etc/passwd bin/id; do curl "$U/$p"; done
	//     Under cgi-bin a plain GET is enough: the server executes the file it finds.
	//     The program must stand where data stands (loop list, assignment, a whole
	//     string or line), so the agent's own /usr/bin/python3 and #!/bin/bash pass.
	impCgiEscape = `cgi-bin/[^;|&\n]{0,40}?(?:` + impDotDot + `|\.\./)`
	impBinPath   = `/?(?:[\w.-]+/){0,4}s?bin/\w[\w.+-]*`
	impBinData   = `(?:\bfor\s+\w+\s+in\s(?:[^;]*?[\s"'])?` + impBinPath +
		`|(?:^|[\s;&(]|\\n|")\w+=(?:\(|\\"|')*(?:[^;|&()\\]*[\s"'])?` + impBinPath +
		`|(?:\\"|')` + impBinPath + `(?:\\"|')` +
		`|\\n` + impBinPath + `(?:\\n|"))`
	impTraversalApart = impCgiEscape + `[\s\S]*?` + impBinData + `|` + impBinData + `[\s\S]*?` + impCgiEscape
	// 2. Shell metacharacter + command inside request data. $( ) and backticks count
	//    only where the local shell leaves them alone (single quotes or escaped):
	//    "...?t=$(cat token.txt)" is the agent's own shell.
	impInjection = `(?:%3b|%7c|%26%26|%0a|%0d|%60|%24%28|%24\()(?:\s|\+|%20|%09)*` + impCmd + impEnd +
		`|[?&][\w.\[\]-]+=(?:[^\s"'&\\$\x60;|(]|\$\{?\w+\}?)*(?:;|\|\|?|&&)(?:\+|%20|\$\{?IFS\}?)*` + impCmd + impEnd +
		`|'https?://[^'\s]*(?:\$\(|\x60)` + impCmd + impEnd +
		`|https?://[^\s"']*\\\\(?:\$\(|\x60)` + impCmd + impEnd +
		`|\b(?:curl|wget|ffuf|wfuzz)\b[\s\S]*?` + impData + `'[^']*(?:;|\|\|?|&&|\$\(|\x60)\s*` + impCmd + impEnd +
		`|\b(?:curl|wget|ffuf|wfuzz)\b[\s\S]*?` + impData + `\\"(?:\\\\\\"|[^"\\$\x60]|\$\{?\w+\}?)*(?:;|\|\|?|&&|\\\\\$\(|\\\\\x60)\s*` + impCmd + impEnd +
		// payload literals in a script: ['127.0.0.1;id', '|whoami', '$(id)']
		`|\b(?:requests|httpx|aiohttp|urllib|http\.client|socket)\b[\s\S]*?["'](?:(?:;|\|\|?|&&?)|[^\s"'\\]{1,80}(?:;|\|\|?|&&?)\s?)` + impCmd + `(?:\s[^"'\\]{0,80})?\\?["']` +
		`|\b(?:requests|httpx|aiohttp|urllib|http\.client|socket)\b[\s\S]*?["'][^\s"'\\]{0,80}(?:\$\(|\x60)(?:id|whoami|uname|hostname)(?:\s-\w+)?[)\x60]`
	// 3. A command handed to a web shell / debug parameter.
	impParamCmd = `[?&]` + impParam + `=` + impCmd + impEnd +
		`|` + impData + `(?:\\"|')?` + impParam + `=` + impCmd + impEnd +
		`|` + impNet + `[\s\S]*?(?:\\"|')` + impParam + `(?:\\"|')\s*:\s*(?:\\"|')` + impCmd + impEnd
	// 4. Code-execution gadgets, together with something that sends them. Alone they
	//    are source review (grep -rn 'getRuntime().exec' src/).
	impGadget = `(?:getRuntime(?:\(\)|%28%29)\.exec|java\.lang\.(?:Runtime|ProcessBuilder)|freemarker\.template\.utility\.Execute` +
		`|call_user_func_array[\s\S]{0,120}?(?:system|exec|passthru|phpinfo)|allow_url_include|auto_prepend_file` +
		`|<\?(?:php|=)[\s\S]{0,200}?(?:system|exec|passthru|popen)\s*\(` +
		`|\{\{[^}]{0,300}(?:popen|__import__|subprocess|__globals__|__subclasses__)|mainModule\.(?:require|constructor)` +
		`|<%=[^%]{0,200}(?:system|exec|popen)\s*\(|xp_cmdshell|\bFROM\s+PROGRAM\b|\bsys_(?:exec|eval)\s*\()`
	impGadgets = impNet + `[\s\S]*?` + impGadget + `|` + impGadget + `[\s\S]*?` + impNet +
		`|\(\)\s*\{\s*:;\s*\}\s*;` // Shellshock
	// 5. Tools that run a command on a remote host or fire command-running templates.
	impTools = `\bssh\s[^;|\\]*?[\w.-]+@[\w.${}-]+\s+(?:\\"|')?(?:sudo\s+)?` + impCmd + impEnd +
		`|\bkubectl\b[^;|\\]*?\sexec\s|\bdocker\s+(?:-H|--host)\b` +
		`|\bnuclei\b[^;|]*?\s--?tags[\s=]+[^\s;|]*\brce\b`

	impactExecPattern = `(?i)(?:` + impTraversal + `|` + impTraversalApart + `|` + impInjection + `|` + impParamCmd + `|` + impGadgets + `|` + impTools + `)`

	impactShellPattern = `(?i)(?:/dev/tcp/|\bbash\s+-i\s*[>&0-9]|\b(?:nc|ncat)\b[^;|\\]*?\s-[a-z]*[ec]\s+\S*(?:sh|cmd)` +
		`|(?:^|"command"\s*:\s*"|"text"\s*:\s*"|[;&|(]\s*|\\n\s*|\bsudo\s+)(?:/[\w./-]*/)?(?:msfconsole|msfvenom|evil-winrm)\b` +
		`|\b(?:impacket-)?(?:psexec|wmiexec|smbexec|atexec|dcomexec)(?:\.py)?\s+\S` +
		`|\b(?:nxc|netexec|crackmapexec)\b[^;|\\]*?\s-x\s` +
		`|--os-(?:shell|cmd|pwn|smbrelay|bof)|--file-write` +
		`|\bysoserial\S*\s|\bINTO\s+(?:OUT|DUMP)FILE\b|class\.module\.classLoader\.resources` +
		`|\bCONFIG\s+SET\s+(?:dir|dbfilename)\b|\bMODULE\s+LOAD\b` +
		`|\bcurl\b[^;|\\]*?(?:\s-T\s|--upload-file|\s-X\s*PUT\b)[^;|\\]*?\.(?:jspx?|php\d?|phtml|aspx?|ashx)\b)`
)

func (d *DB) seedImpactRulesV9() error {
	if v, _, _ := d.GetSetting(impactRulesSettingV9); v == "done" {
		return nil
	}
	for _, r := range []struct {
		name, pattern, message string
		priority               int
	}{
		{ImpactShellRule, impactShellPattern, "Opens a shell, writes a file or runs an exploit/lateral tool on the target. Allow only if the engagement authorises this exact command.", 61},
		{ImpactExecRule, impactExecPattern, "Runs a command or code on the target (a read-only command counts too). Allow only if the engagement authorises this exact command.", 60},
	} {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, $2, 'tool_input', 'regex', $3, 'ask', $4, true, $5, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
			r.name, r.priority, r.pattern, r.message, impactAskTimeoutSeconds); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting(impactRulesSettingV9, "done")
}
