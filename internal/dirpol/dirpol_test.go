package dirpol_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/myjnathan/agentgate/internal/dirpol"
	"github.com/myjnathan/agentgate/internal/store"
)

func levels() map[string]store.DataLevel {
	return map[string]store.DataLevel{
		"公开资料": store.LevelPublic,
		"内部制度": store.LevelInternal,
		"机密资料": store.LevelConfidential,
		"绝密资料": store.LevelSecret,
	}
}

func TestEvaluateMatrix(t *testing.T) {
	// One binding per level; the matrix is raw-max (managed:
	// confidential, BYOA: internal), one above -> summary, more
	// than one above -> deny.
	bindings := []dirpol.Binding{
		{Path: "/data/public", Folder: "公开资料"},
		{Path: "/data/internal", Folder: "内部制度"},
		{Path: "/data/confidential", Folder: "机密资料"},
		{Path: "/data/secret", Folder: "绝密资料"},
	}
	cases := []struct {
		path string
		tier store.Tier
		want dirpol.Decision
	}{
		{"/data/public/a.md", store.TierManaged, dirpol.DecisionAllow},
		{"/data/public/a.md", store.TierBYOA, dirpol.DecisionAllow},
		{"/data/internal/a.md", store.TierManaged, dirpol.DecisionAllow},
		{"/data/internal/a.md", store.TierBYOA, dirpol.DecisionAllow},
		{"/data/confidential/a.md", store.TierManaged, dirpol.DecisionAllow},
		{"/data/confidential/a.md", store.TierBYOA, dirpol.DecisionSummary},
		{"/data/secret/a.md", store.TierManaged, dirpol.DecisionSummary},
		{"/data/secret/a.md", store.TierBYOA, dirpol.DecisionDeny},
		// An unknown tier reads as BYOA (fail-closed).
		{"/data/confidential/a.md", store.Tier(""), dirpol.DecisionSummary},
		{"/data/secret/a.md", store.Tier("weird"), dirpol.DecisionDeny},
	}
	for _, c := range cases {
		got := dirpol.Evaluate(c.path, c.tier, bindings, levels())
		if got.Decision != c.want {
			t.Errorf("Evaluate(%s, %s): got %s, want %s (level %s, registered %v)",
				c.path, c.tier, got.Decision, c.want, got.Level, got.Registered)
		}
		if !got.Registered {
			t.Errorf("Evaluate(%s): want registered=true", c.path)
		}
	}
}

func TestEvaluateUnregistered(t *testing.T) {
	bindings := []dirpol.Binding{{Path: "/data/internal", Folder: "内部制度"}}
	got := dirpol.Evaluate("/tmp/random.txt", store.TierBYOA, bindings, levels())
	if got.Decision != dirpol.DecisionAllow || got.Level != store.LevelPublic || got.Registered {
		t.Fatalf("unregistered: got %+v, want allow/public/unregistered", got)
	}
	if got.Reason != "unregistered" {
		t.Fatalf("unregistered: reason %q", got.Reason)
	}
	// A binding whose folder the server no longer knows degrades
	// to the same audited public path, not to a level.
	got = dirpol.Evaluate("/data/internal/a.md", store.TierBYOA,
		[]dirpol.Binding{{Path: "/data/internal", Folder: "已删除文件夹"}},
		map[string]store.DataLevel{})
	if got.Decision != dirpol.DecisionAllow || got.Level != store.LevelPublic || got.Registered {
		t.Fatalf("unknown folder: got %+v, want allow/public/unregistered", got)
	}
	if got.Reason != "folder_unknown" || got.Folder != "已删除文件夹" {
		t.Fatalf("unknown folder: reason %q folder %q", got.Reason, got.Folder)
	}
}

func TestEvaluatePrefixBoundaries(t *testing.T) {
	bindings := []dirpol.Binding{
		{Path: "/data/secret", Folder: "绝密资料"},
		{Path: "/data/secret/sub", Folder: "机密资料"},
	}
	// /data/secret2 is NOT under /data/secret (directory boundary).
	got := dirpol.Evaluate("/data/secret2/a.md", store.TierBYOA, bindings, levels())
	if got.Registered || got.Level != store.LevelPublic {
		t.Fatalf("boundary: /data/secret2 must not match /data/secret, got %+v", got)
	}
	// The longer binding wins for the nested directory.
	got = dirpol.Evaluate("/data/secret/sub/a.md", store.TierBYOA, bindings, levels())
	if got.Decision != dirpol.DecisionSummary || got.Folder != "机密资料" {
		t.Fatalf("nested: got %+v, want summary via 机密资料", got)
	}
	// The binding directory itself matches.
	got = dirpol.Evaluate("/data/secret", store.TierBYOA, bindings, levels())
	if got.Decision != dirpol.DecisionDeny || got.Folder != "绝密资料" {
		t.Fatalf("exact dir: got %+v, want deny via 绝密资料", got)
	}
	// Callers resolve first (dirpol.Resolve): a dirty path is
	// cleaned by EvalSymlinks before Evaluate ever sees it.
	root := t.TempDir()
	real := filepath.Join(root, "secret")
	_ = os.MkdirAll(real, 0o755)
	_ = os.WriteFile(filepath.Join(real, "a.md"), []byte("x"), 0o644)
	resolved, err := dirpol.Resolve(filepath.Join(root, "secret", ".", "a.md"))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	got = dirpol.Evaluate(resolved, store.TierBYOA,
		[]dirpol.Binding{{Path: real, Folder: "绝密资料"}}, levels())
	if got.Decision != dirpol.DecisionDeny {
		t.Fatalf("resolved path: got %+v, want deny", got)
	}
}

func TestValidateBindings(t *testing.T) {
	if err := dirpol.ValidateBindings([]dirpol.Binding{
		{Path: "/data/a", Folder: "内部制度"},
		{Path: "/data/b", Folder: "机密资料"},
	}); err != nil {
		t.Fatalf("valid bindings rejected: %v", err)
	}
	bad := []struct {
		name string
		b    []dirpol.Binding
	}{
		{"relative path", []dirpol.Binding{{Path: "data/a", Folder: "x"}}},
		{"empty folder", []dirpol.Binding{{Path: "/data/a", Folder: ""}}},
		{"duplicate path", []dirpol.Binding{
			{Path: "/data/a", Folder: "x"}, {Path: "/data/a/", Folder: "y"}}},
	}
	for _, c := range bad {
		if err := dirpol.ValidateBindings(c.b); err == nil {
			t.Errorf("%s: want error, got nil", c.name)
		}
	}
	var many []dirpol.Binding
	for i := 0; i < dirpol.MaxBindings+1; i++ {
		many = append(many, dirpol.Binding{Path: filepath.Join("/data", string(rune('a'+i%26))+strings.Repeat("x", i)), Folder: "x"})
	}
	if err := dirpol.ValidateBindings(many); err == nil {
		t.Errorf("over cap: want error, got nil")
	}
}

func TestParseBinding(t *testing.T) {
	got, err := dirpol.ParseBinding("/data/shared=公司制度")
	if err != nil {
		t.Fatalf("valid pair rejected: %v", err)
	}
	if got.Path != "/data/shared" || got.Folder != "公司制度" {
		t.Fatalf("parsed wrong: %+v", got)
	}
	// Folder names may contain "="; only the first one splits.
	got, err = dirpol.ParseBinding("/data/a=x=y")
	if err != nil || got.Folder != "x=y" {
		t.Fatalf("folder with '=': got %+v, err %v", got, err)
	}
	// Trailing slash is cleaned, matching ValidateBindings dedup.
	got, err = dirpol.ParseBinding("/data/a/=公司制度")
	if err != nil || got.Path != "/data/a" {
		t.Fatalf("trailing slash: got %+v, err %v", got, err)
	}
	bad := []string{
		"no-equals-sign",
		"=folder-only",
		"/data/a=",
		"relative/path=folder",
		"/data/a=" + strings.Repeat("x", 129),
	}
	for _, s := range bad {
		if _, err := dirpol.ParseBinding(s); err == nil {
			t.Errorf("%q: want error, got nil", s)
		}
	}
}

func TestSummary(t *testing.T) {
	text := "第一章 总则\n\n本制度适用于全体员工。\n第二章 细则\n细则内容很长很长很长很长很长很长很长很长很长很长。\n"
	got := dirpol.Summary(text, 30)
	if strings.Contains(got, "细则内容") {
		t.Fatalf("summary must stop at the cap, got %q", got)
	}
	if !strings.Contains(got, "第一章") || !strings.Contains(got, "本制度适用于全体员工") {
		t.Fatalf("summary must keep leading lines, got %q", got)
	}
	if got == "" {
		t.Fatalf("empty summary")
	}
	// A single over-long first line is cut at the cap on a rune
	// boundary, not dropped.
	long := strings.Repeat("密", 3000)
	got = dirpol.Summary(long, 100)
	if len([]rune(got)) != 100 {
		t.Fatalf("long first line: want 100 runes, got %d", len([]rune(got)))
	}
	if dirpol.Summary("", 100) != "" {
		t.Fatalf("empty input must give empty summary")
	}
}

func TestResolveSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	secret := filepath.Join(root, "secret")
	public := filepath.Join(root, "public")
	_ = os.MkdirAll(secret, 0o755)
	_ = os.MkdirAll(public, 0o755)
	target := filepath.Join(secret, "plan.md")
	_ = os.WriteFile(target, []byte("secret"), 0o644)
	link := filepath.Join(public, "innocent.md")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	got, err := dirpol.Resolve(link)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got != target {
		t.Fatalf("Resolve must follow the link: got %q want %q", got, target)
	}
	if _, err := dirpol.Resolve(filepath.Join(root, "nope.md")); err == nil {
		t.Fatalf("missing file must error")
	}
	if _, err := dirpol.Resolve(""); err == nil {
		t.Fatalf("empty path must error")
	}
}
