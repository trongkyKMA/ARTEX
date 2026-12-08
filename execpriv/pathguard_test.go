package execpriv

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func setupProt(t *testing.T) (data, keys, work string) {
	t.Helper()
	root := t.TempDir()
	data = filepath.Join(root, "data")
	keys = filepath.Join(root, "keys")
	work = filepath.Join(data, "tasks", "7", "i3")
	for _, d := range []string{work, filepath.Join(data, "transcripts"), filepath.Join(data, "traffic", "_ca"), filepath.Join(data, "uploads"), keys} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(keys, "jwt.key"), []byte("k"), 0o600)
	SetProtection(Protection{DataDir: data, Secrets: []string{keys, filepath.Join(root, "config.json")}})
	t.Cleanup(func() { SetProtection(Protection{}); protMu.Lock(); prot = resolvedProtection{}; protMu.Unlock() })
	return data, keys, work
}

func in(kv map[string]string) []byte { b, _ := json.Marshal(kv); return b }

func TestCheckFileTool(t *testing.T) {
	data, keys, work := setupProt(t)
	root := filepath.Dir(data)
	outside := "/opt/artex/skills/x/SKILL.md" // not under the temp dir (t.TempDir is)
	if runtime.GOOS == "windows" {
		outside = `C:rtex-not-temp\skills\SKILL.md`
	}
	cases := []struct {
		name, tool string
		input      map[string]string
		blocked    bool
	}{
		{"read own file", "Read", map[string]string{"file_path": "notes.txt"}, false},
		{"write own file", "Write", map[string]string{"file_path": filepath.Join(work, "x.py")}, false},
		{"read jwt key", "Read", map[string]string{"file_path": filepath.Join(keys, "jwt.key")}, true},
		{"read config", "Read", map[string]string{"file_path": filepath.Join(root, "config.json")}, true},
		{"relative escape to keys", "Read", map[string]string{"file_path": "../../../../keys/jwt.key"}, true},
		{"read transcripts", "Read", map[string]string{"file_path": filepath.Join(data, "transcripts", "a.jsonl")}, true},
		{"read CA key", "Read", map[string]string{"file_path": filepath.Join(data, "traffic", "_ca", "mitmproxy-ca.pem")}, true},
		{"read other task", "Read", map[string]string{"file_path": filepath.Join(data, "tasks", "8", "x")}, false},
		{"read uploads", "Read", map[string]string{"file_path": filepath.Join(data, "uploads", "wordlist.txt")}, false},
		{"write uploads", "Write", map[string]string{"file_path": filepath.Join(data, "uploads", "x")}, true},
		{"write outside", "Write", map[string]string{"file_path": outside}, true},
		{"write tmp", "Write", map[string]string{"file_path": filepath.Join(os.TempDir(), "artex-x.txt")}, false},
		{"grep whole root", "Grep", map[string]string{"pattern": "x", "path": root}, true},
		{"grep data dir", "Grep", map[string]string{"pattern": "x", "path": data}, true},
		{"grep work dir", "Grep", map[string]string{"pattern": "x"}, false},
		{"glob abs pattern on keys", "Glob", map[string]string{"pattern": filepath.ToSlash(keys) + "/*"}, true},
		{"ls data dir names", "LS", map[string]string{"path": data}, false},
		{"other tool ignored", "Bash", map[string]string{"command": "cat " + filepath.Join(keys, "jwt.key")}, false},
	}
	for _, c := range cases {
		got := CheckFileTool(c.tool, in(c.input), work) != ""
		if got != c.blocked {
			t.Errorf("%s: blocked=%v want %v", c.name, got, c.blocked)
		}
	}
}

func TestCheckFileToolSymlinkToSecret(t *testing.T) {
	_, keys, work := setupProt(t)
	link := filepath.Join(work, "innocent.txt")
	if err := os.Symlink(filepath.Join(keys, "jwt.key"), link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if CheckFileTool("Read", in(map[string]string{"file_path": "innocent.txt"}), work) == "" {
		t.Fatal("symlink to the JWT key was not blocked")
	}
}

func TestGlobStaticPrefix(t *testing.T) {
	for in, want := range map[string]string{"/app/keys/*.key": "/app/keys/", "src/**/*.go": "src/", "*.go": "", "/etc/passwd": "/etc/passwd"} {
		if got := globStaticPrefix(in); got != want {
			t.Errorf("globStaticPrefix(%q)=%q want %q", in, got, want)
		}
	}
}

func TestTaskUID(t *testing.T) {
	if TaskUID(0) != DefaultUID || TaskUID(5) != TaskUIDBase+5 || TaskUID(TaskUIDSpan+5) != TaskUIDBase+5 {
		t.Error("unexpected task uid mapping")
	}
}
