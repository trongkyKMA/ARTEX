package execpriv

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// The in-process file tools run as the server's own user (root in Docker), so the
// OS permissions set up for the dropped shell uid do not apply to them. This guard
// is their boundary. It is code-owned (not a DB intercept rule), so it cannot be
// disabled from the UI or by an agent that can edit rules.

// Protection lists what the file tools must not touch.
type Protection struct {
	DataDir string   // agent dirs inside it stay usable; the rest is internal
	Secrets []string // files or directories that must never be read or written (key dir, jwt.key, config.json…)
}

var (
	protMu sync.RWMutex
	prot   resolvedProtection
)

type resolvedProtection struct {
	set         bool
	dataDir     string
	secrets     []string
	writeRoots  []string
	readDenyAll []string // absolute roots denied for reads on this OS (e.g. /proc)
}

// agentReadDirs are data-directory entries agents may read; agentWriteDirs those
// they may write.
var (
	agentReadDirs  = map[string]bool{"tasks": true, "sessions": true, PublicDirName: true, UploadsDirName: true}
	agentWriteDirs = map[string]bool{"tasks": true, "sessions": true}
)

// UploadsDirName is where operators put files (wordlists, API specs…) that agents
// should be able to read: <data>/uploads.
const UploadsDirName = "uploads"

// SetProtection installs the file-tool policy. Call once at startup.
func SetProtection(p Protection) {
	r := resolvedProtection{set: true}
	if p.DataDir != "" {
		r.dataDir = canonical(p.DataDir)
		for name := range agentWriteDirs {
			r.writeRoots = append(r.writeRoots, filepath.Join(r.dataDir, name))
		}
	}
	for _, s := range p.Secrets {
		if s != "" {
			r.secrets = append(r.secrets, canonical(s))
		}
	}
	for _, t := range []string{os.TempDir(), "/tmp", "/var/tmp"} {
		if runtime.GOOS == "windows" && strings.HasPrefix(t, "/") {
			continue
		}
		r.writeRoots = append(r.writeRoots, canonical(t))
	}
	if runtime.GOOS == "linux" {
		r.readDenyAll = []string{"/proc", "/sys"}
	}
	protMu.Lock()
	prot = r
	protMu.Unlock()
}

// Tool access kinds.
const (
	accessRead   = iota // read one file
	accessWrite         // create / modify a file
	accessSearch        // walk a tree (Glob/Grep): root must not contain anything protected
	accessList          // list one directory (names only)
)

// CheckFileTool returns a non-empty reason when a file tool call must be refused.
// workingDir is the agent's working directory (relative paths resolve against
// it, as the SDK does).
func CheckFileTool(toolName string, input []byte, workingDir string) string {
	protMu.RLock()
	p := prot
	protMu.RUnlock()
	if !p.set {
		return ""
	}
	var in struct {
		FilePath     string `json:"file_path"`
		NotebookPath string `json:"notebook_path"`
		Path         string `json:"path"`
		Pattern      string `json:"pattern"`
	}
	_ = json.Unmarshal(input, &in)

	type target struct {
		path string
		kind int
	}
	var targets []target
	switch toolName {
	case "Read":
		targets = append(targets, target{in.FilePath, accessRead})
	case "Write", "Edit", "MultiEdit":
		targets = append(targets, target{in.FilePath, accessWrite})
	case "NotebookEdit":
		targets = append(targets, target{firstNonEmpty(in.NotebookPath, in.FilePath), accessWrite})
	case "LS":
		targets = append(targets, target{in.Path, accessList})
	case "Glob":
		targets = append(targets, target{in.Path, accessSearch})
		if pre := globStaticPrefix(in.Pattern); pre != "" && isAbsAny(pre) {
			targets = append(targets, target{pre, accessSearch})
		}
	case "Grep":
		targets = append(targets, target{in.Path, accessSearch})
	default:
		return ""
	}
	for _, t := range targets {
		abs := resolve(t.path, workingDir)
		if reason := p.check(abs, t.kind); reason != "" {
			return reason
		}
	}
	return ""
}

func (p resolvedProtection) check(abs string, kind int) string {
	for _, root := range p.readDenyAll {
		if within(abs, root) {
			return "该路径属于系统运行时信息（/proc、/sys），平台禁止文件工具访问"
		}
	}
	for _, s := range p.secrets {
		if within(abs, s) {
			return "该路径存放 ARTEX 平台自身的密钥/配置，平台禁止 Agent 访问"
		}
		if kind == accessSearch && within(s, abs) {
			return "搜索范围包含 ARTEX 平台的密钥/配置目录，请把 path 缩小到工作目录或目标相关目录"
		}
	}
	if p.dataDir != "" {
		if within(abs, p.dataDir) && abs != p.dataDir {
			first := strings.SplitN(filepath.ToSlash(mustRel(p.dataDir, abs)), "/", 2)[0]
			allowed := agentReadDirs
			if kind == accessWrite {
				allowed = agentWriteDirs
			}
			if !allowed[first] {
				return "该路径是 ARTEX 平台内部数据（转录、流量、证据、CA 私钥等），平台禁止 Agent 访问；请只在工作目录内读写"
			}
		}
		if kind == accessSearch && within(p.dataDir, abs) {
			return "搜索范围包含 ARTEX 平台内部数据目录，请把 path 缩小到工作目录"
		}
		if kind == accessWrite && abs == p.dataDir {
			return "只能在工作目录内写文件"
		}
	}
	if kind == accessWrite {
		for _, root := range p.writeRoots {
			if within(abs, root) {
				return ""
			}
		}
		return "平台只允许 Agent 在自己的工作目录（或临时目录）内写文件，请改写到工作目录"
	}
	return ""
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func isAbsAny(p string) bool { return filepath.IsAbs(p) || strings.HasPrefix(p, "/") }

// globStaticPrefix returns the directory part of a glob pattern before its first
// wildcard, e.g. "/app/keys/*.key" → "/app/keys".
func globStaticPrefix(pattern string) string {
	i := strings.IndexAny(pattern, "*?[{")
	if i < 0 {
		return pattern
	}
	pre := pattern[:i]
	if j := strings.LastIndexAny(pre, `/\`); j >= 0 {
		return pre[:j+1]
	}
	return ""
}

// resolve turns a tool path into an absolute path with symlinks resolved as far
// as the path exists, so a symlink planted in the working directory cannot point
// the in-process tools at a protected file.
func resolve(p, workingDir string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		p = "."
	}
	if !isAbsAny(p) {
		base := workingDir
		if base == "" {
			base, _ = os.Getwd()
		}
		p = filepath.Join(base, p)
	}
	return canonical(p)
}

// canonical cleans p and resolves symlinks in its longest existing prefix.
func canonical(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	p = filepath.Clean(p)
	rest := ""
	cur := p
	for {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			if rest == "" {
				return r
			}
			return filepath.Join(r, rest)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}

// within reports whether p is root or below it.
func within(p, root string) bool {
	if runtime.GOOS == "windows" {
		p, root = strings.ToLower(p), strings.ToLower(root)
	}
	if p == root {
		return true
	}
	rel, err := filepath.Rel(root, p)
	return err == nil && rel != "." && filepath.IsLocal(rel)
}

func mustRel(root, p string) string {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return p
	}
	return rel
}
