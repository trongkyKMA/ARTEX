//go:build linux

package execpriv

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/secretenv"
)

// TestSandboxEndToEnd runs the real path an agent shell takes: exec "bash" (found
// on PATH → the shim → artex-exec → setpriv) with the env the agents pass. It
// needs root and the wrapper installed (the Docker image, or the test image in
// docs), and is skipped elsewhere.
func TestSandboxEndToEnd(t *testing.T) {
	if !Enabled() {
		t.Skip("exec sandbox not available (needs linux, root and " + WrapperPath + ")")
	}
	root := t.TempDir()
	// t.TempDir's parent is 0700; production data dirs live under a 0755 path.
	_ = os.Chmod(filepath.Dir(root), 0o755)
	_ = os.Chmod(root, 0o755)
	data := filepath.Join(root, "data")
	keys := filepath.Join(root, "keys")
	for _, d := range []string{filepath.Join(data, "transcripts"), filepath.Join(data, "traffic", "_ca"), keys} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(t, filepath.Join(keys, "jwt.key"), "JWTKEY", 0o600)
	mustWrite(t, filepath.Join(data, "transcripts", "t1.jsonl"), "curl -u admin:pw", 0o644)
	mustWrite(t, filepath.Join(data, "traffic", "_ca", "mitmproxy-ca.pem"), "CAKEY", 0o644)
	_ = os.Chmod(keys, 0o700)

	t.Setenv("FAKE_SERVICE_API_KEY", "leakme")
	secretenv.Scrub()

	lastLock = lastLock.AddDate(-1, 0, 0)
	run7 := filepath.Join(data, "tasks", "7", "i1")
	run8 := filepath.Join(data, "tasks", "8", "i1")
	home7 := PrepareTaskDirs(data, TaskUID(7), filepath.Join(data, "tasks", "7"), run7)
	PrepareTaskDirs(data, TaskUID(8), filepath.Join(data, "tasks", "8"), run8)
	mustWrite(t, filepath.Join(run8, "creds.txt"), "task8-secret", 0o644)
	_ = os.Chown(filepath.Join(run8, "creds.txt"), TaskUID(8), TaskUID(8))

	sh := func(script string) (string, error) {
		c := exec.Command("bash", "-c", script)
		c.Dir = run7
		c.Env = append(os.Environ(), Env(TaskUID(7), home7)...)
		out, err := c.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	mustOK := func(name, script string) string {
		out, err := sh(script)
		if err != nil {
			t.Errorf("%s: expected success, got %v: %s", name, err, out)
		}
		return out
	}
	mustFail := func(name, script string) {
		if out, err := sh(script); err == nil {
			t.Errorf("%s: expected failure, got success: %s", name, out)
		}
	}

	if got := mustOK("uid", "id -u"); got != strconv.Itoa(TaskUID(7)) {
		t.Errorf("shell runs as uid %q, want %d", got, TaskUID(7))
	}
	if got := mustOK("nested bash keeps uid", "bash -c 'id -u'"); got != strconv.Itoa(TaskUID(7)) {
		t.Errorf("nested shell uid %q", got)
	}
	if got := mustOK("home", `printf %s "$HOME"`); got != home7 {
		t.Errorf("HOME=%q want %q", got, home7)
	}
	mustOK("write own run dir", "echo x > out.txt && cat out.txt")
	mustOK("write own home", "touch $HOME/.curlrc")
	mustFail("read jwt key", "cat "+filepath.Join(keys, "jwt.key"))
	mustFail("read transcripts", "cat "+filepath.Join(data, "transcripts", "t1.jsonl"))
	mustFail("read CA key", "cat "+filepath.Join(data, "traffic", "_ca", "mitmproxy-ca.pem"))
	mustFail("list other task", "ls "+filepath.Join(data, "tasks", "8"))
	mustFail("read other task file", "cat "+filepath.Join(run8, "creds.txt"))
	mustFail("list data dir", "ls "+data)
	mustFail("read server environ", "cat /proc/1/environ")
	mustFail("write system dir", "touch /usr/local/bin/planted")
	if out := mustOK("env", "env"); strings.Contains(out, "leakme") {
		t.Error("scrubbed secret leaked into the agent environment")
	}
	if out := mustOK("no_new_privs", "grep NoNewPrivs /proc/self/status"); !strings.HasSuffix(out, "1") {
		t.Errorf("no_new_privs not set: %s", out)
	}
	// Raw sockets stay available for scanning (ARTEX_EXEC_CAPS default net_raw).
	mustOK("raw socket", `python3 -c "import socket; socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)"`)
	if out := mustOK("capabilities", "grep -E '^Cap(Eff|Bnd)' /proc/self/status"); !strings.Contains(out, "0000000000002000") {
		t.Errorf("expected only CAP_NET_RAW, got: %s", out)
	}
}

func mustWrite(t *testing.T, p, s string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), mode); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(p, mode)
}
