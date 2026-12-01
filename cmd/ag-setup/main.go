// ag-setup is the employee-side onboarding tool (thin adapter layer).
//
// It runs the device-code login against an AgentGate server, then
// detects locally installed desktop agents and writes gateway
// configuration for each one it knows how to configure:
//
//   - DSH          -> ~/.agentgate/agents/dsh.json + prints dsh plugin config
//   - Claude Code  -> ~/.claude/agentgate-mcp.json (MCP server entry)
//   - Codex        -> ~/.agentgate/agents/codex.json
//
// The platform contract never depends on these adapters; they only
// write configuration. Any agent can also be configured manually:
// model base URL = <server>/v1, MCP URL = <server>/mcp, token = ag_at_…
//
// With --sidecar, the agent's model base URL points at the local
// privacy gateway (ag-guard, backlog F15) instead of the enterprise
// gateway directly; ag-guard must be running on the machine.
//
// With -dir (repeatable, backlog F42), a local directory is bound
// to a registered folder name and merged into the sidecar config
// (~/.agentgate/guard.json) so the file-read proxy can enforce the
// directory x tier policy — no hand-editing JSON.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/myjnathan/agentgate/internal/dirpol"
	"github.com/myjnathan/agentgate/internal/sidecar"
)

// dirFlag collects repeatable -dir values (local-path=folder-name).
type dirFlag []string

func (d *dirFlag) String() string { return strings.Join(*d, ",") }
func (d *dirFlag) Set(v string) error {
	*d = append(*d, v)
	return nil
}

func main() {
	server := flag.String("server", "http://127.0.0.1:8787", "AgentGate server base URL")
	agent := flag.String("agent", "dsh", "agent type: dsh | claude-code | codex | workbuddy | other")
	tier := flag.String("tier", "byoa", "requested tier: byoa | managed")
	// Attestation (backlog F14): the evidence this agent reports with
	// its login. The config hash covers the gateway configuration
	// below (never the token); the binary hash covers this executable.
	version := flag.String("version", "0.1.0", "agent version reported for attestation")
	plugins := flag.String("plugins", "", "installed plugins, comma-separated")
	guard := flag.Bool("guard", false, "report that egress guard rules are applied")
	// Sidecar (backlog F15): route model traffic through the local
	// privacy gateway instead of talking to the enterprise gateway
	// directly. Implies -guard (the sidecar IS the guard) and writes
	// the sidecar URL as the agent's model base URL.
	useSidecar := flag.Bool("sidecar", false, "route model traffic through the local privacy gateway (ag-guard)")
	sidecarURL := flag.String("sidecar-url", "http://127.0.0.1:18765", "local sidecar base URL")
	// Directory bindings (backlog F42): bind a local directory to a
	// registered folder so the sidecar's file-read proxy can enforce
	// the directory x tier policy. Repeatable; written into the
	// sidecar config (guard.json) after login, never hand-edited.
	var dirs dirFlag
	flag.Var(&dirs, "dir", "bind a local directory to a registered folder: <local-path>=<folder-name> (repeatable)")
	guardConfig := flag.String("guard-config", "", "sidecar config file to write directory bindings into (default ~/.agentgate/guard.json)")
	flag.Parse()

	// The model base the agent will use: the sidecar when requested,
	// the gateway directly otherwise.
	modelBase := *server + "/v1"
	guardApplied := *guard
	if *useSidecar {
		modelBase = strings.TrimSuffix(*sidecarURL, "/") + "/v1"
		guardApplied = true
	}

	// 1. Start device code.
	var start struct {
		Code   string `json:"code"`
		Secret string `json:"secret"`
	}
	if err := postJSON(*server+"/api/setup/device/start", map[string]any{"agent_type": *agent, "tier": *tier}, &start); err != nil {
		fatal("start device login: %v", err)
	}
	fmt.Printf("请打开 AgentGate 网页并登录，在「批准设备码」处输入: %s\n", start.Code)

	// 1b. Submit attestation, bound to this device code. A failed
	// submission does not stop the login: the platform decides at
	// approval time (a managed request without a passing report is
	// downgraded to BYOA, not refused).
	submitAttestation(*server, start.Code, start.Secret, *agent, *tier, *version, *plugins, guardApplied, modelBase)
	fmt.Println("等待批准中…")

	// 2. Poll until approved.
	var token string
	deadline := time.Now().Add(10 * time.Minute)
	for time.Now().Before(deadline) {
		var poll struct {
			Status string `json:"status"`
			Token  string `json:"token"`
		}
		if err := postJSON(*server+"/api/setup/device/poll", map[string]any{"code": start.Code, "secret": start.Secret}, &poll); err != nil {
			fatal("poll: %v", err)
		}
		switch poll.Status {
		case "approved":
			token = poll.Token
			goto approved
		case "denied", "expired":
			fatal("login %s", poll.Status)
		}
		time.Sleep(2 * time.Second)
	}
	fatal("timed out waiting for approval")
approved:
	fmt.Println("批准成功，正在写入 Agent 配置…")

	// 3. Write config for detected agents.
	home, _ := os.UserHomeDir()
	cfg := map[string]any{
		"server":        *server,
		"model_base":    modelBase,
		"mcp_url":       *server + "/mcp",
		"token":         token,
		"agent_type":    *agent,
		"tier":          *tier,
		"configured_at": time.Now().Format(time.RFC3339),
	}
	wrote := []string{}
	agDir := filepath.Join(home, ".agentgate", "agents")
	_ = os.MkdirAll(agDir, 0o700)
	// Generic record (used by all adapters and for support).
	if writeJSONFile(filepath.Join(agDir, *agent+".json"), cfg) == nil {
		wrote = append(wrote, filepath.Join(agDir, *agent+".json"))
	}
	// Claude Code style MCP config snippet.
	if _, err := os.Stat(filepath.Join(home, ".claude")); err == nil {
		mcpCfg := map[string]any{"mcpServers": map[string]any{
			"agentgate": map[string]any{"type": "http", "url": *server + "/mcp",
				"headers": map[string]string{"Authorization": "Bearer " + token}},
		}}
		p := filepath.Join(home, ".claude", "agentgate-mcp.json")
		if writeJSONFile(p, mcpCfg) == nil {
			wrote = append(wrote, p+" (merge into .claude.json mcpServers)")
		}
	}
	for _, p := range wrote {
		fmt.Println("  wrote:", p)
	}
	// 4. Directory bindings (backlog F42): merge into the sidecar
	// config so the file-read proxy knows which local directories
	// map to which registered folders. A bound path that does not
	// exist on this machine (shared drive not mounted yet) is only
	// a warning: the binding still lands and takes effect once the
	// drive is mounted; a bad pair is a hard error instead.
	if len(dirs) > 0 {
		var bindings []dirpol.Binding
		for _, raw := range dirs {
			b, err := dirpol.ParseBinding(raw)
			if err != nil {
				fatal("invalid -dir %q: %v", raw, err)
			}
			if st, err := os.Stat(b.Path); err != nil || !st.IsDir() {
				fmt.Printf("提示：目录 %s 在本机不存在或不是目录（共享盘未挂载时也会这样），绑定仍会写入，挂载后生效。\n", b.Path)
			}
			bindings = append(bindings, b)
		}
		guardPath := *guardConfig
		if guardPath == "" {
			guardPath = filepath.Join(home, ".agentgate", "guard.json")
		}
		merged, err := sidecar.WriteDirectoryBindings(guardPath, *server, bindings)
		if err != nil {
			fatal("write directory bindings: %v", err)
		}
		fmt.Printf("目录绑定已写入 %s（共 %d 条）：\n", guardPath, len(merged))
		for _, b := range merged {
			fmt.Printf("  %s -> %s\n", b.Path, b.Folder)
		}
		fmt.Println("请重启 ag-guard 使绑定生效（ag-guard 只在启动时读取 guard.json）。")
	}
	fmt.Println("完成。今后在你的 Agent 中：模型地址指向 " + modelBase + "，MCP 指向 " + *server + "/mcp。")
	if *useSidecar {
		fmt.Println("模型流量经本地隐私网关 ag-guard 脱敏后才离开本机；请确认 ag-guard 正在运行（ag-guard -gateway " + *server + "），否则模型调用会失败。")
	}
}

// submitAttestation reports this agent's evidence for its device-code
// login (backlog F14). The config hash is taken over the gateway
// configuration ag-setup is about to write, minus the token (which
// does not exist yet) — it proves the agent was configured from the
// enterprise template, and it never contains a secret.
func submitAttestation(server, code, secret, agent, tier, version, plugins string, guard bool, modelBase string) {
	cfgHash := configHash(server, agent, tier, modelBase)
	var pluginList []string
	for _, p := range strings.Split(plugins, ",") {
		if p = strings.TrimSpace(p); p != "" {
			pluginList = append(pluginList, p)
		}
	}
	binHash := ""
	if exe, err := os.Executable(); err == nil {
		if b, err := os.ReadFile(exe); err == nil {
			sum := sha256.Sum256(b)
			binHash = hex.EncodeToString(sum[:])
		}
	}
	report := map[string]any{
		"version": version, "config_hash": cfgHash, "binary_hash": binHash,
		"plugins": pluginList, "guard_applied": guard, "os": runtime.GOOS,
		// F40 slice 2: the baseline key this tool can truthfully
		// report — the model endpoint it is about to configure.
		// The other baseline keys (audit/im-remote) are not
		// agent-side settings this tool knows, so they stay
		// unreported here and read as unverified, never failed.
		"config": map[string]string{"model_endpoint": modelBase},
	}
	var out struct {
		Verdict struct {
			Status  string   `json:"status"`
			Reasons []string `json:"reasons,omitempty"`
		} `json:"verdict"`
	}
	if err := postJSON(server+"/api/setup/device/attest",
		map[string]any{"code": code, "secret": secret, "report": report}, &out); err != nil {
		fmt.Printf("证明提交失败（登录继续，批准时可能被降级为自带级）: %v\n", err)
		return
	}
	fmt.Printf("Agent 证明已提交，裁决: %s", out.Verdict.Status)
	if len(out.Verdict.Reasons) > 0 {
		fmt.Printf("（%s）", strings.Join(out.Verdict.Reasons, ","))
	}
	fmt.Println()
}

// configHash is the SHA-256 of the canonical gateway configuration
// (server / model_base / mcp_url / agent_type / tier), the same
// values ag-setup writes into the agent config file, minus the
// token. json.Marshal sorts map keys, so the hash is deterministic.
func configHash(server, agent, tier, modelBase string) string {
	b, _ := json.Marshal(map[string]any{
		"server": server, "model_base": modelBase, "mcp_url": server + "/mcp",
		"agent_type": agent, "tier": tier,
	})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func postJSON(url string, in, out any) error {
	b, _ := json.Marshal(in)
	resp, err := http.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("http %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func writeJSONFile(path string, v any) error {
	b, _ := json.MarshalIndent(v, "", "  ")
	return os.WriteFile(path, b, 0o600)
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "ag-setup: "+format+"\n", args...)
	os.Exit(1)
}
