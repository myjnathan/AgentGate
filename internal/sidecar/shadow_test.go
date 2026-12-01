package sidecar_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/myjnathan/agentgate/internal/sidecar"
)

// F43 slice 1: the heartbeat carries this machine's shadow-AI
// scan — a Claude Code state directory under the sidecar's home
// must be reported as an install-evidence detection.
func TestHeartbeatCarriesShadowScan(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	gw := &fakeGateway{}
	srv, s := startSidecarServer(t, gw, sidecar.Config{
		AgentType: "dsh", HeartbeatIntervalSecs: 1,
	})
	srv.StartBackground()
	if code, _ := postChat(t, s.URL, "tok", "mock-eco", "hello"); code != 200 {
		t.Fatalf("seed chat: got %d", code)
	}
	waitFor(t, "heartbeat", func() bool { return gw.heartbeatCount() >= 1 })
	var hb struct {
		Shadow []struct {
			AgentID  string `json:"agent_id"`
			Name     string `json:"name"`
			Evidence string `json:"evidence"`
		} `json:"shadow_agents"`
	}
	if err := json.Unmarshal([]byte(gw.lastHeartbeat()), &hb); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range hb.Shadow {
		if d.AgentID == "" || d.Name == "" {
			t.Fatalf("shadow entry must carry id and name: %+v", d)
		}
		switch d.Evidence {
		case "install", "process", "install+process":
		default:
			t.Fatalf("shadow entry has bad evidence %q: %+v", d.Evidence, d)
		}
		if d.AgentID == "claude-code" && d.Evidence == "install" {
			found = true
		}
	}
	if !found {
		t.Fatalf("heartbeat must carry claude-code install evidence, got %+v", hb.Shadow)
	}
}
