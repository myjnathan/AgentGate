package shadow_test

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/myjnathan/agentgate/internal/shadow"
)

// mapFS is an in-memory filesystem for the scanner: keys are
// slash-separated paths exactly as expandPath produces them on the
// test OS (linux here, so "/" separators and no drive letters).
type mapFS struct {
	files map[string]string
}

func (m mapFS) Exists(path string) bool {
	_, ok := m.files[path]
	return ok
}

func (m mapFS) ReadFile(path string) ([]byte, error) {
	b, ok := m.files[path]
	if !ok {
		return nil, fmt.Errorf("no such file: %s", path)
	}
	return []byte(b), nil
}

func TestDefaultSignatures(t *testing.T) {
	sigs := shadow.DefaultSignatures()
	if len(sigs) != 4 {
		t.Fatalf("want 4 default signatures, got %d", len(sigs))
	}
	seen := map[string]bool{}
	for _, s := range sigs {
		if s.ID == "" || s.Name == "" || s.Vendor == "" {
			t.Fatalf("signature missing id/name/vendor: %+v", s)
		}
		if seen[s.ID] {
			t.Fatalf("duplicate signature id %q", s.ID)
		}
		seen[s.ID] = true
		if len(s.InstallPaths) == 0 {
			t.Fatalf("signature %q has no install paths", s.ID)
		}
		if len(s.ProcessNames) == 0 {
			t.Fatalf("signature %q has no process names", s.ID)
		}
		for _, p := range s.InstallPaths {
			switch p.OS {
			case "", "darwin", "linux", "windows":
			default:
				t.Fatalf("signature %q: bad OS tag %q", s.ID, p.OS)
			}
			if p.Path == "" {
				t.Fatalf("signature %q: empty install path", s.ID)
			}
		}
	}
	for _, want := range []string{"dsh", "claude-code", "codex", "workbuddy"} {
		if !seen[want] {
			t.Fatalf("missing signature %q", want)
		}
	}
}

func TestScanInstallEvidence(t *testing.T) {
	home := "/home/lixiaofeng"
	fs := mapFS{files: map[string]string{
		filepath.Join(home, ".claude"): "",
	}}
	got := shadow.Scan(fs, home, "linux", nil, shadow.DefaultSignatures())
	if len(got) != 1 || got[0].AgentID != "claude-code" || got[0].Evidence != shadow.EvidenceInstall {
		t.Fatalf("state dir must detect claude-code as install evidence, got %+v", got)
	}
	if got[0].Version != "" {
		t.Fatalf("CLI agent without bundle metadata must have empty version, got %q", got[0].Version)
	}
}

func TestScanProcessEvidence(t *testing.T) {
	fs := mapFS{files: map[string]string{}}
	// Case-insensitive, basename, .exe stripped: a running codex
	// is process evidence even with no install trace.
	got := shadow.Scan(fs, "/home/lixiaofeng", "linux", []string{"Codex.EXE", "bash"}, shadow.DefaultSignatures())
	if len(got) != 1 || got[0].AgentID != "codex" || got[0].Evidence != shadow.EvidenceProcess {
		t.Fatalf("running process must detect codex as process evidence, got %+v", got)
	}
	// A full path in the process list still matches on the basename.
	got = shadow.Scan(fs, "/home/lixiaofeng", "linux", []string{"/usr/local/bin/claude"}, shadow.DefaultSignatures())
	if len(got) != 1 || got[0].AgentID != "claude-code" {
		t.Fatalf("process path must match on basename, got %+v", got)
	}
}

func TestScanBothEvidence(t *testing.T) {
	home := "/home/lixiaofeng"
	fs := mapFS{files: map[string]string{
		filepath.Join(home, ".codex"): "",
	}}
	got := shadow.Scan(fs, home, "linux", []string{"codex"}, shadow.DefaultSignatures())
	if len(got) != 1 || got[0].Evidence != shadow.EvidenceInstallProcess {
		t.Fatalf("install + process must merge to install+process, got %+v", got)
	}
}

func TestScanIgnoresUnknown(t *testing.T) {
	fs := mapFS{files: map[string]string{
		"/home/lixiaofeng/.config/some-other-app": "",
	}}
	got := shadow.Scan(fs, "/home/lixiaofeng", "linux", []string{"firefox", "code"}, shadow.DefaultSignatures())
	if len(got) != 0 {
		t.Fatalf("unknown software must not be reported, got %+v", got)
	}
}

func TestScanAppBundleVersion(t *testing.T) {
	home := "/Users/lixiaofeng"
	app := "/Applications/WorkBuddy.app"
	plist := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleShortVersionString</key>
<string>5.11.3</string>
</dict></plist>`
	fs := mapFS{files: map[string]string{
		app: "",
		filepath.Join(app, "Contents", "Info.plist"): plist,
	}}
	got := shadow.Scan(fs, home, "darwin", nil, shadow.DefaultSignatures())
	if len(got) != 1 || got[0].AgentID != "workbuddy" {
		t.Fatalf("app bundle must detect workbuddy, got %+v", got)
	}
	if got[0].Version != "5.11.3" {
		t.Fatalf("bundle version = %q, want 5.11.3", got[0].Version)
	}
	// A bundle without a version string still detects, versionless.
	fs2 := mapFS{files: map[string]string{app: ""}}
	got = shadow.Scan(fs2, home, "darwin", nil, shadow.DefaultSignatures())
	if len(got) != 1 || got[0].Version != "" {
		t.Fatalf("bundle without plist must detect with empty version, got %+v", got)
	}
}

func TestScanOSFiltering(t *testing.T) {
	// The darwin-only WorkBuddy .app must not fire on linux, and
	// the linux-only dsh binary path must not fire on darwin.
	fs := mapFS{files: map[string]string{
		"/Applications/WorkBuddy.app": "",
	}}
	got := shadow.Scan(fs, "/home/lixiaofeng", "linux", nil, shadow.DefaultSignatures())
	if len(got) != 0 {
		t.Fatalf("darwin-only path must not match on linux, got %+v", got)
	}
	fs = mapFS{files: map[string]string{
		"/home/lixiaofeng/.local/bin/dsh": "",
	}}
	got = shadow.Scan(fs, "/home/lixiaofeng", "darwin", nil, shadow.DefaultSignatures())
	if len(got) != 0 {
		t.Fatalf("linux-only path must not match on darwin, got %+v", got)
	}
}

func TestScanEmptyHomeSkipsHomePaths(t *testing.T) {
	// With no home directory the scanner must not stat relative
	// paths: "~/.claude" must simply not match.
	fs := mapFS{files: map[string]string{".claude": ""}}
	got := shadow.Scan(fs, "", "linux", nil, shadow.DefaultSignatures())
	if len(got) != 0 {
		t.Fatalf("empty home must skip home paths, got %+v", got)
	}
}

func TestNormalize(t *testing.T) {
	in := []shadow.DetectedAgent{
		{AgentID: "codex", Name: "Codex", Evidence: shadow.EvidenceProcess},
		{AgentID: "claude-code", Name: "Claude Code", Version: "1.2.3", Evidence: shadow.EvidenceInstall},
		{AgentID: "codex", Name: "Codex", Version: "0.9.0", Evidence: shadow.EvidenceInstall},
		{AgentID: "claude-code", Name: "Claude Code", Evidence: shadow.EvidenceInstallProcess},
	}
	got := shadow.Normalize(in)
	if len(got) != 2 {
		t.Fatalf("normalize must dedupe to 2, got %+v", got)
	}
	if got[0].AgentID != "claude-code" || got[1].AgentID != "codex" {
		t.Fatalf("normalize must sort by agent id, got %+v", got)
	}
	if got[0].Evidence != shadow.EvidenceInstallProcess || got[0].Version != "1.2.3" {
		t.Fatalf("claude-code must keep strongest evidence and version, got %+v", got[0])
	}
	if got[1].Evidence != shadow.EvidenceInstall || got[1].Version != "0.9.0" {
		t.Fatalf("codex must keep install evidence and version, got %+v", got[1])
	}
}

func TestValidateList(t *testing.T) {
	ok := []shadow.DetectedAgent{{AgentID: "codex", Name: "Codex", Evidence: shadow.EvidenceInstall}}
	if err := shadow.ValidateList(ok); err != nil {
		t.Fatalf("valid list must pass: %v", err)
	}
	bad := []shadow.DetectedAgent{{AgentID: "codex", Name: "Codex", Evidence: "hearsay"}}
	if err := shadow.ValidateList(bad); err == nil {
		t.Fatal("unknown evidence must be rejected")
	}
	bad = []shadow.DetectedAgent{{AgentID: "", Name: "Codex", Evidence: shadow.EvidenceInstall}}
	if err := shadow.ValidateList(bad); err == nil {
		t.Fatal("empty agent id must be rejected")
	}
	bad = []shadow.DetectedAgent{{AgentID: "codex", Name: "Codex", Version: strings.Repeat("1", 65), Evidence: shadow.EvidenceInstall}}
	if err := shadow.ValidateList(bad); err == nil {
		t.Fatal("overlong version must be rejected")
	}
	many := make([]shadow.DetectedAgent, shadow.MaxPerHeartbeat+1)
	for i := range many {
		many[i] = shadow.DetectedAgent{AgentID: fmt.Sprintf("agent-%d", i), Name: "Agent", Evidence: shadow.EvidenceInstall}
	}
	if err := shadow.ValidateList(many); err == nil {
		t.Fatalf("more than %d detections must be rejected", shadow.MaxPerHeartbeat)
	}
}

func TestListProcesses(t *testing.T) {
	// Linux CI: /proc must yield a non-empty process list without
	// error. The test binary itself is a process, so the list is
	// never empty on a live system.
	procs, err := shadow.ListProcesses()
	if err != nil {
		t.Fatalf("ListProcesses must not error: %v", err)
	}
	if len(procs) == 0 {
		t.Fatal("ListProcesses must return at least one process")
	}
	for _, p := range procs {
		if strings.TrimSpace(p) == "" {
			t.Fatal("process names must be non-empty")
		}
	}
}
