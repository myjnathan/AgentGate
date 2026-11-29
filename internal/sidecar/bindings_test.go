package sidecar_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/myjnathan/agentgate/internal/dirpol"
	"github.com/myjnathan/agentgate/internal/sidecar"
)

// TestWriteDirectoryBindings covers the ag-setup -dir write path
// (backlog F42 slice 3): fresh file creation, merge replace/append,
// preservation of unrelated fields, and failure atomicity.
func TestWriteDirectoryBindings(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "guard.json")

	// Fresh file: gateway_url comes from the caller, bindings land.
	merged, err := sidecar.WriteDirectoryBindings(path,
		"http://127.0.0.1:8787",
		[]dirpol.Binding{{Path: "/data/shared", Folder: "公司制度"}})
	if err != nil {
		t.Fatalf("fresh write: %v", err)
	}
	if len(merged) != 1 || merged[0].Folder != "公司制度" {
		t.Fatalf("fresh merged = %+v", merged)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("guard.json perms = %v, err %v", st.Mode().Perm(), err)
	}
	var cfg sidecar.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("written file is not valid config: %v", err)
	}
	if cfg.GatewayURL != "http://127.0.0.1:8787" || cfg.Listen != sidecar.DefaultListen {
		t.Fatalf("fresh config = %+v", cfg)
	}
	if len(cfg.Directories) != 1 || cfg.Directories[0].Path != "/data/shared" {
		t.Fatalf("fresh directories = %+v", cfg.Directories)
	}

	// Merge: same path replaces the folder, a new path appends, and
	// unrelated fields survive (gateway_url is authoritative: the
	// setup-time server must not overwrite it).
	seed := map[string]any{
		"gateway_url":  "https://gw.example",
		"listen":       "127.0.0.1:19999",
		"banned_words": []string{"test_sensitive"},
		"agent_tier":   "managed",
		"directories":  []map[string]string{{"path": "/data/shared", "folder": "旧文件夹"}, {"path": "/data/old", "folder": "机密资料"}},
	}
	b, _ := json.Marshal(seed)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	merged, err = sidecar.WriteDirectoryBindings(path,
		"http://127.0.0.1:8787",
		[]dirpol.Binding{{Path: "/data/shared/", Folder: "公司制度"}, {Path: "/data/new", Folder: "公开资料"}})
	if err != nil {
		t.Fatalf("merge write: %v", err)
	}
	want := []dirpol.Binding{
		{Path: "/data/shared", Folder: "公司制度"},
		{Path: "/data/old", Folder: "机密资料"},
		{Path: "/data/new", Folder: "公开资料"},
	}
	if len(merged) != len(want) {
		t.Fatalf("merged = %+v, want %+v", merged, want)
	}
	for i := range want {
		if merged[i] != want[i] {
			t.Fatalf("merged[%d] = %+v, want %+v", i, merged[i], want[i])
		}
	}
	raw, _ = os.ReadFile(path)
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.GatewayURL != "https://gw.example" || cfg.Listen != "127.0.0.1:19999" ||
		len(cfg.BannedWords) != 1 || cfg.AgentTier != "managed" {
		t.Fatalf("merge must preserve other fields, got %+v", cfg)
	}
	if len(cfg.Directories) != 3 {
		t.Fatalf("directories after merge = %+v", cfg.Directories)
	}

	// Invalid bindings or an invalid existing file leave the file
	// untouched.
	before, _ := os.ReadFile(path)
	if _, err := sidecar.WriteDirectoryBindings(path, "http://127.0.0.1:8787",
		[]dirpol.Binding{{Path: "relative", Folder: "x"}}); err == nil {
		t.Errorf("relative path: want error, got nil")
	}
	if _, err := sidecar.WriteDirectoryBindings(path, "http://127.0.0.1:8787", nil); err == nil {
		t.Errorf("empty bindings: want error, got nil")
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Errorf("failed write changed the file")
	}
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := sidecar.WriteDirectoryBindings(path, "http://127.0.0.1:8787",
		[]dirpol.Binding{{Path: "/data/x", Folder: "y"}}); err == nil || !strings.Contains(err.Error(), "invalid sidecar config") {
		t.Errorf("corrupt existing file: want invalid-config error, got %v", err)
	}
	if after, _ := os.ReadFile(path); string(after) != "{not json" {
		t.Errorf("corrupt file must stay untouched")
	}

	// A fresh file with no gateway URL anywhere is refused: the
	// sidecar would fail validation on it anyway.
	fresh := filepath.Join(dir, "sub", "guard.json")
	if _, err := sidecar.WriteDirectoryBindings(fresh, "",
		[]dirpol.Binding{{Path: "/data/x", Folder: "y"}}); err == nil {
		t.Errorf("missing gateway_url: want error, got nil")
	}
	if _, err := os.Stat(fresh); !os.IsNotExist(err) {
		t.Errorf("refused write must not create the file")
	}
}
