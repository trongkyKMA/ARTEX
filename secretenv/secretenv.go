// Package secretenv keeps platform secrets that arrive through environment
// variables out of the process environment once they have been read.
//
// Every process the agents start (Bash, interactive shells, custom tools, stdio
// MCP servers) inherits os.Environ(). A prompt-injected agent that runs `env` or
// reads /proc/self/environ would otherwise get the database DSN (with password),
// LLM API keys, the update token and the setup token (GHSA-9fqx-7xv3-gj58 class).
// Scrub snapshots those variables and removes them from the environment; code
// that needs them reads them through Get.
package secretenv

import (
	"os"
	"regexp"
	"strings"
	"sync"
)

// Fixed names that ARTEX reads as secrets.
var names = []string{
	"ARTEX_PG_DSN",
	"ANTHROPIC_API_KEY",
	"OPENAI_API_KEY",
	"ARTEX_UPDATE_GITHUB_TOKEN",
	"ARTEX_SETUP_TOKEN",
	"ARTEX_LLM_PROXY", // may carry user:pass@
	"POSTGRES_PASSWORD",
}

// secretLike matches other variables that look like credentials. They are removed
// from the environment too (and still readable through Get).
var secretLike = regexp.MustCompile(`(?i)(API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|_DSN$|CREDENTIAL|PRIVATE_KEY)`)

var (
	mu       sync.RWMutex
	snapshot = map[string]string{}
	scrubbed bool
)

// Get returns the value of a secret variable: the snapshot taken by Scrub, or the
// live environment when Scrub has not run (tests, tools).
func Get(name string) string {
	mu.RLock()
	defer mu.RUnlock()
	if v, ok := snapshot[name]; ok {
		return v
	}
	return os.Getenv(name)
}

// Scrub snapshots every secret variable and unsets it in the process
// environment. Safe to call more than once. Returns the names removed.
func Scrub() []string {
	mu.Lock()
	defer mu.Unlock()
	var removed []string
	take := func(k, v string) {
		if _, done := snapshot[k]; !done {
			snapshot[k] = v
		}
		_ = os.Unsetenv(k)
		removed = append(removed, k)
	}
	for _, n := range names {
		if v, ok := os.LookupEnv(n); ok {
			take(n, v)
		}
	}
	for _, kv := range os.Environ() {
		k, v := splitKV(kv)
		if k != "" && secretLike.MatchString(k) && !strings.HasSuffix(strings.ToUpper(k), "_TOKENS") {
			take(k, v)
		}
	}
	scrubbed = true
	return removed
}

func splitKV(kv string) (string, string) {
	for i := 1; i < len(kv); i++ { // i=1: Windows has "=C:=..." entries
		if kv[i] == '=' {
			return kv[:i], kv[i+1:]
		}
	}
	return "", ""
}
