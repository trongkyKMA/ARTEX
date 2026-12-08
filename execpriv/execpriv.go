// Package execpriv separates what the AI agents can touch from the platform's own
// secrets (GHSA-9fqx-7xv3-gj58 class: a target page prompt-injects the agent into
// running shell commands on the scanning host).
//
// Three layers:
//
//  1. Privilege drop (Linux, server running as root, wrapper installed — the
//     Docker image): every shell the agents start (Bash, interactive shells,
//     custom script tools, stdio MCP servers) goes through WrapperPath, which
//     switches to an unprivileged uid with setpriv. Each task gets its own uid
//     and a private 0700 working directory + HOME, so one task cannot read or
//     plant files in another task's directory, and nothing persists in a shared
//     HOME. The data directory's internals (transcripts, traffic, evidence, CA
//     key, stores) are root-only.
//  2. Path guard for the in-process file tools (Read/Write/Edit/LS/Glob/Grep run
//     inside the server, as the server's user): reads of the key directory,
//     config file and data-directory internals are refused, and writes are
//     limited to agent working directories and the temp dir. Applies on every
//     platform.
//  3. Environment scrubbing lives in package secretenv.
package execpriv

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"time"
)

// WrapperPath is the privilege-dropping launcher installed by the Docker image
// (see Dockerfile: docker/artex-exec). Usage: artex-exec <program> [args...].
const WrapperPath = "/usr/local/bin/artex-exec"

const (
	// DefaultUID runs agent processes that are not tied to a task (chat).
	DefaultUID = 10001
	// MCPUID runs stdio MCP servers.
	MCPUID = 10002
	// Task uids are TaskUIDBase + taskID mod TaskUIDSpan.
	TaskUIDBase = 20000
	TaskUIDSpan = 40000
)

// Data-directory entries the agents may use. Everything else under the data
// directory is platform-internal.
var agentDirs = map[string]bool{"tasks": true, "sessions": true, PublicDirName: true, UploadsDirName: true}

// PublicDirName holds files agents must be able to read (the MITM CA cert).
const PublicDirName = "public"

var (
	enabledOnce sync.Once
	enabled     bool
)

// Enabled reports whether agent processes are started under a dropped uid.
// Set ARTEX_EXEC_SANDBOX=off to disable (not recommended).
func Enabled() bool {
	enabledOnce.Do(func() {
		if runtime.GOOS != "linux" || os.Geteuid() != 0 || os.Getenv("ARTEX_EXEC_SANDBOX") == "off" {
			return
		}
		if fi, err := os.Stat(WrapperPath); err == nil && !fi.IsDir() {
			enabled = true
		}
	})
	return enabled
}

// TaskUID is the uid agent processes of a task run as.
func TaskUID(taskID int64) int {
	if taskID <= 0 {
		return DefaultUID
	}
	return TaskUIDBase + int(taskID%TaskUIDSpan)
}

// Env returns the variables the wrapper reads: which uid to switch to and the
// HOME to use. nil when the sandbox is off.
func Env(uid int, home string) []string {
	if !Enabled() {
		return nil
	}
	return []string{"ARTEX_EXEC_UID=" + strconv.Itoa(uid), "ARTEX_EXEC_HOME=" + home}
}

// Wrap rewrites a program invocation to go through the wrapper when the sandbox
// is on, so it runs under the uid given by ARTEX_EXEC_UID in its environment.
func Wrap(name string, args []string) (string, []string) {
	if !Enabled() {
		return name, args
	}
	return WrapperPath, append([]string{name}, args...)
}

// PrepareTaskDirs makes <dataDir>/tasks/<id>[/i<n>] private to the task's uid and
// returns the HOME the task's processes use. dirs are the directories the agent
// works in (task dir first). No-op (returns "") when the sandbox is off.
func PrepareTaskDirs(dataDir string, uid int, dirs ...string) string {
	if !Enabled() || len(dirs) == 0 {
		return ""
	}
	LockDataDir(dataDir)
	_ = os.Chmod(filepath.Join(dataDir, "tasks"), 0o711)
	_ = os.Chmod(filepath.Join(dataDir, "sessions"), 0o711)
	home := filepath.Join(dirs[0], ".home")
	for _, d := range append(dirs, home) {
		_ = os.MkdirAll(d, 0o700)
		_ = os.Chown(d, uid, uid)
		_ = os.Chmod(d, 0o700)
	}
	return home
}

var (
	lockMu   sync.Mutex
	lastLock time.Time
)

// LockDataDir makes the data directory traversable but not listable, and every
// platform-internal entry in it root-only. Agent directories (tasks/, sessions/,
// public/) are handled by PrepareTaskDirs. Throttled; no-op when the sandbox is off.
func LockDataDir(dataDir string) {
	if !Enabled() || dataDir == "" {
		return
	}
	lockMu.Lock()
	defer lockMu.Unlock()
	if time.Since(lastLock) < 30*time.Second {
		return
	}
	lastLock = time.Now()
	_ = os.Chmod(dataDir, 0o711)
	ents, err := os.ReadDir(dataDir)
	if err != nil {
		return
	}
	for _, e := range ents {
		p := filepath.Join(dataDir, e.Name())
		switch {
		case e.Name() == PublicDirName || e.Name() == UploadsDirName:
			_ = os.Chmod(p, 0o755)
		case agentDirs[e.Name()]:
			_ = os.Chmod(p, 0o711)
		case e.IsDir():
			_ = os.Chmod(p, 0o700)
		default:
			_ = os.Chmod(p, 0o600)
		}
	}
}

// OwnLike gives path (and any directories created for it below root) the owner
// of root, so a file the in-process Write/Edit tools created as the server user
// stays usable by the task's shell. No-op when the sandbox is off.
func OwnLike(root, path string) {
	if !Enabled() || root == "" || path == "" {
		return
	}
	uid, gid, ok := owner(root)
	if !ok || uid == 0 {
		return
	}
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." || !filepath.IsLocal(rel) {
		return
	}
	cur := root
	for _, part := range splitPath(rel) {
		cur = filepath.Join(cur, part)
		if fi, err := os.Lstat(cur); err != nil || fi.Mode()&os.ModeSymlink != 0 {
			return
		}
		_ = os.Lchown(cur, uid, gid)
	}
}

func splitPath(rel string) []string {
	var out []string
	for rel != "" && rel != "." {
		dir, file := filepath.Split(rel)
		out = append([]string{file}, out...)
		rel = filepath.Clean(dir)
		if rel == string(filepath.Separator) {
			break
		}
	}
	return out
}
