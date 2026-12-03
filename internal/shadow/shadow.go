// Package shadow implements shadow AI discovery (backlog F43): the
// detection half of "first know how many agents are out there". An
// ag-guard sidecar scans its own machine for traces of known desktop
// agents — installed applications, state directories and running
// processes — and reports only the type, version and evidence kind
// through the heartbeat. It never reads prompts, file contents or
// network traffic, and it never executes a detected binary
// (versions come from .app bundle metadata only).
//
// The evidence model follows osquery's software-inventory tables
// (apps/programs for installed applications, the file table for
// state directories, processes for running software; see arthur.ai
// "Can osquery Detect AI Agents?", 2026-11): five kinds of evidence,
// of which we use three — install path, state directory and running
// process. A state directory is strong evidence the agent has
// actually run, not just that a binary sits on disk. Like osquery,
// we detect presence, not usage.
package shadow

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Evidence kinds.
const (
	EvidenceInstall        = "install"
	EvidenceProcess        = "process"
	EvidenceInstallProcess = "install+process"
)

// MaxPerHeartbeat caps how many detections one heartbeat may carry,
// so a hostile client cannot stuff the terminal inventory.
const MaxPerHeartbeat = 32

// InstallPath is one place a known agent leaves a trace.
type InstallPath struct {
	OS   string // "" = any OS, else "darwin", "linux" or "windows"
	Path string // "~" = the user's home; "%VAR%" is expanded on Windows; "/" separators
}

// Signature is one known desktop agent: the maintained detection
// library (backlog F43). Paths are the install and state-directory
// traces verified against the vendor's install documentation; the
// library is versioned with the sidecar and extended as new agents
// are verified — an unverified path is never added, a wrong path
// only costs a miss (see docs/shadow-ai.md).
type Signature struct {
	ID           string
	Name         string
	Vendor       string
	InstallPaths []InstallPath
	ProcessNames []string // matched case-insensitively on the process basename
}

// DetectedAgent is one agent found on a machine: type, best-effort
// version and how it was found. Version is "" when no bundle
// metadata was available — presence is the signal, version is a
// bonus.
type DetectedAgent struct {
	AgentID  string `json:"agent_id"`
	Name     string `json:"name"`
	Version  string `json:"version,omitempty"`
	Evidence string `json:"evidence"`
}

// Validate checks one detection's shape.
func (d DetectedAgent) Validate() error {
	if d.AgentID == "" || len(d.AgentID) > 64 {
		return fmt.Errorf("agent_id must be 1-64 characters")
	}
	if d.Name == "" || len(d.Name) > 128 {
		return fmt.Errorf("name must be 1-128 characters")
	}
	if len(d.Version) > 64 {
		return fmt.Errorf("version must be at most 64 characters")
	}
	switch d.Evidence {
	case EvidenceInstall, EvidenceProcess, EvidenceInstallProcess:
	default:
		return fmt.Errorf("evidence must be install, process or install+process")
	}
	return nil
}

// ValidateList checks a heartbeat's detection list.
func ValidateList(ds []DetectedAgent) error {
	if len(ds) > MaxPerHeartbeat {
		return fmt.Errorf("too many shadow agents (max %d)", MaxPerHeartbeat)
	}
	for _, d := range ds {
		if err := d.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// evidenceRank orders evidence kinds for merging duplicates:
// install+process is stronger than either alone.
func evidenceRank(e string) int {
	switch e {
	case EvidenceInstallProcess:
		return 2
	case EvidenceInstall:
		return 1
	default:
		return 0
	}
}

// Normalize dedupes detections by agent ID (strongest evidence
// wins, a known version beats an unknown one) and sorts by agent
// ID, so the stored list is stable regardless of scan order.
func Normalize(ds []DetectedAgent) []DetectedAgent {
	byID := map[string]DetectedAgent{}
	for _, d := range ds {
		cur, ok := byID[d.AgentID]
		if !ok {
			byID[d.AgentID] = d
			continue
		}
		merged := cur
		if evidenceRank(d.Evidence) > evidenceRank(cur.Evidence) {
			merged.Evidence = d.Evidence
		}
		if merged.Version == "" {
			merged.Version = d.Version
		}
		if merged.Name == "" {
			merged.Name = d.Name
		}
		byID[d.AgentID] = merged
	}
	out := make([]DetectedAgent, 0, len(byID))
	for _, d := range byID {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AgentID < out[j].AgentID })
	return out
}

// FS is the filesystem surface the scanner needs: existence checks
// plus a bounded read for .app bundle metadata. The production
// implementation is OSFilesystem; tests use a map.
type FS interface {
	Exists(path string) bool
	ReadFile(path string) ([]byte, error)
}

// osFS is the production FS: os.Stat for existence, a size-capped
// read for bundle metadata (a plist is small; never read an
// unbounded file on a stranger's machine).
type osFS struct{}

// OSFilesystem returns the production filesystem implementation.
func OSFilesystem() FS { return osFS{} }

func (osFS) Exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func (osFS) ReadFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

var envVarPattern = regexp.MustCompile(`%([A-Za-z_][A-Za-z0-9_]*)%`)

// expandPath resolves a library path template: "~" becomes home,
// "%VAR%" is expanded from the environment (Windows syntax;
// harmless elsewhere), "/" becomes the OS separator. It returns ""
// when a "~" path cannot be resolved because home is unknown, so
// the caller skips it instead of statting a relative path.
func expandPath(tpl, home string) string {
	p := tpl
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home == "" {
			return ""
		}
		p = filepath.Join(home, strings.TrimPrefix(p, "~/"))
	}
	p = envVarPattern.ReplaceAllStringFunc(p, func(m string) string {
		name := m[1 : len(m)-1]
		if v, ok := os.LookupEnv(name); ok {
			return v
		}
		return m
	})
	return filepath.FromSlash(p)
}

// normalizeProcessName reduces a process entry to a comparable
// basename: strip directories and a trailing .exe, lowercase.
func normalizeProcessName(p string) string {
	p = filepath.Base(filepath.FromSlash(p))
	p = strings.TrimSuffix(strings.ToLower(p), ".exe")
	return strings.ToLower(p)
}

var bundleVersionRe = regexp.MustCompile(`<key>CFBundleShortVersionString</key>\s*<string>([^<]*)</string>`)

// bundleVersion reads a macOS .app bundle's short version from its
// Info.plist. Non-bundle paths return "". The scanner never runs a
// detected binary to ask for its version — bundle metadata is the
// only version source.
func bundleVersion(fs FS, path string) string {
	if !strings.HasSuffix(strings.ToLower(path), ".app") {
		return ""
	}
	b, err := fs.ReadFile(filepath.Join(path, "Contents", "Info.plist"))
	if err != nil || len(b) == 0 {
		return ""
	}
	m := bundleVersionRe.FindSubmatch(b)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(string(m[1]))
}

// Scan checks the signature library against the filesystem and the
// running process list, returning one detection per agent found.
// Install evidence is any matching install/state path; process
// evidence is any matching running process name. The scan is
// stat-only plus the caller's process list — it never executes a
// detected binary.
func Scan(fs FS, home, osName string, processes []string, sigs []Signature) []DetectedAgent {
	procSet := map[string]bool{}
	for _, p := range processes {
		procSet[normalizeProcessName(p)] = true
	}
	var out []DetectedAgent
	for _, sig := range sigs {
		install := false
		version := ""
		for _, ip := range sig.InstallPaths {
			if ip.OS != "" && ip.OS != osName {
				continue
			}
			path := expandPath(ip.Path, home)
			if path == "" || !fs.Exists(path) {
				continue
			}
			install = true
			if v := bundleVersion(fs, path); v != "" {
				version = v
			}
		}
		process := false
		for _, name := range sig.ProcessNames {
			if procSet[strings.ToLower(name)] {
				process = true
				break
			}
		}
		if !install && !process {
			continue
		}
		ev := EvidenceProcess
		if install {
			ev = EvidenceInstall
			if process {
				ev = EvidenceInstallProcess
			}
		}
		out = append(out, DetectedAgent{AgentID: sig.ID, Name: sig.Name, Version: version, Evidence: ev})
	}
	return out
}

// DefaultSignatures is the v1 detection library (backlog F43):
// DSH, Claude Code, Codex and WorkBuddy. Every path was verified
// against the vendor's install documentation — see
// docs/shadow-ai.md for the source of each entry. New agents are
// added here with their sources; the list is data, not code.
func DefaultSignatures() []Signature {
	return []Signature{
		{
			ID: "dsh", Name: "DSH", Vendor: "DeepSeek Harness",
			InstallPaths: []InstallPath{
				{OS: "darwin", Path: "/Applications/DSH Desktop.app"},
				{OS: "darwin", Path: "/Applications/dsh-desktop.app"},
				{OS: "darwin", Path: "~/Applications/DSH Desktop.app"},
				{OS: "darwin", Path: "~/Applications/dsh-desktop.app"},
				{OS: "linux", Path: "~/.local/bin/dsh"},
				{OS: "linux", Path: "/usr/local/bin/dsh"},
				{OS: "windows", Path: "%LOCALAPPDATA%/ai.deepseek.dsh.desktop"},
				{Path: "~/.dsh"},
			},
			ProcessNames: []string{"dsh", "dsh-desktop", "DSH Desktop"},
		},
		{
			ID: "claude-code", Name: "Claude Code", Vendor: "Anthropic",
			InstallPaths: []InstallPath{
				{OS: "darwin", Path: "~/.local/bin/claude"},
				{OS: "darwin", Path: "/usr/local/bin/claude"},
				{OS: "linux", Path: "~/.local/bin/claude"},
				{OS: "linux", Path: "/usr/local/bin/claude"},
				{Path: "~/.claude"},
				{Path: "~/.claude.json"},
			},
			ProcessNames: []string{"claude"},
		},
		{
			ID: "codex", Name: "Codex", Vendor: "OpenAI",
			InstallPaths: []InstallPath{
				{OS: "darwin", Path: "~/.local/bin/codex"},
				{OS: "darwin", Path: "/usr/local/bin/codex"},
				{OS: "linux", Path: "~/.local/bin/codex"},
				{OS: "linux", Path: "/usr/local/bin/codex"},
				{Path: "~/.codex"},
			},
			ProcessNames: []string{"codex"},
		},
		{
			ID: "workbuddy", Name: "WorkBuddy", Vendor: "Tencent",
			InstallPaths: []InstallPath{
				{OS: "darwin", Path: "/Applications/WorkBuddy.app"},
				{OS: "darwin", Path: "~/Applications/WorkBuddy.app"},
				{OS: "darwin", Path: "~/WorkBuddy"},
				{OS: "windows", Path: "%LOCALAPPDATA%/Programs/WorkBuddy"},
				{OS: "windows", Path: "~/workbuddy"},
			},
			ProcessNames: []string{"WorkBuddy", "workbuddy"},
		},
	}
}
