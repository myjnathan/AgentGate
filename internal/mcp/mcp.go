// Package mcp exposes AgentGate's capabilities as a remote MCP server
// (JSON-RPC 2.0 over HTTP, streamable-HTTP style) so any MCP-capable
// desktop agent can consume enterprise tools without a bespoke plugin.
// Tool-level authorization is enforced server-side per token tier, and
// every tool call is audited. Tool results pass a DLP scan before they
// are returned, because tool output is the second entry point for
// sensitive data into a model's context.
package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/myjnathan/agentgate/internal/audit"
	"github.com/myjnathan/agentgate/internal/auth"
	"github.com/myjnathan/agentgate/internal/federation"
	"github.com/myjnathan/agentgate/internal/folderkb"
	"github.com/myjnathan/agentgate/internal/guard"
	"github.com/myjnathan/agentgate/internal/inject"
	"github.com/myjnathan/agentgate/internal/kb"
	"github.com/myjnathan/agentgate/internal/knowpack"
	"github.com/myjnathan/agentgate/internal/otel"
	"github.com/myjnathan/agentgate/internal/pluginpol"
	"github.com/myjnathan/agentgate/internal/restadapter"
	"github.com/myjnathan/agentgate/internal/semidx"
	"github.com/myjnathan/agentgate/internal/store"
	"github.com/myjnathan/agentgate/internal/toolrisk"
)

type Server struct {
	st    *store.Store
	auth  *auth.Service
	audit *audit.Log
	det   *guard.Detector
	fed   *federation.Registry
	rest  *restadapter.Adapter
	fk    *folderkb.Registry
	semix *semidx.Index
	// tracer is the OpenTelemetry exporter (F16); nil or disabled
	// means no tracing. Spans carry metadata only — never tool
	// arguments or results (see docs/opentelemetry.md).
	tracer *otel.Tracer
	// injSuspicion is the session-suspicion tracker (F39 slice 2)
	// shared with the model gateway; nil means the action
	// fallback is off.
	injSuspicion *inject.Tracker
	// confirms is the pending high-risk call confirmation store
	// (F41 slice 1) shared with the management API; nil means
	// the confirm path is off and confirm decisions fail closed.
	confirms *toolrisk.Confirmations
	// ToolMinTier: minimum tier required per tool (default BYOA).
	ToolMinTier map[string]store.Tier
}

// SetTracer wires the OpenTelemetry exporter (backlog F16).
func (s *Server) SetTracer(tr *otel.Tracer) {
	s.tracer = tr
}

// SetFolderKB wires the folder knowledge-base registry (backlog
// F18) used by kb_catalog / kb_structure / kb_section and by the
// folder half of kb_search.
func (s *Server) SetFolderKB(fk *folderkb.Registry) {
	s.fk = fk
}

// SetSemanticIndex wires the semantic index (backlog F19) used by
// the kb_entries tool.
func (s *Server) SetSemanticIndex(ix *semidx.Index) {
	s.semix = ix
}

// SetInjectionSuspicion wires the session-suspicion tracker
// (backlog F39, slice 2) shared with the model gateway. Nil
// means the action fallback is off.
func (s *Server) SetInjectionSuspicion(tr *inject.Tracker) {
	s.injSuspicion = tr
}

// SetConfirmations wires the pending high-risk call confirmation
// store (backlog F41, slice 1) shared with the management API.
// Nil means the confirm path is off and confirm decisions fail
// closed (denied) instead of suspending the call.
func (s *Server) SetConfirmations(c *toolrisk.Confirmations) {
	s.confirms = c
}

func New(st *store.Store, au *auth.Service, al *audit.Log, det *guard.Detector, fed *federation.Registry, rest *restadapter.Adapter) *Server {
	return &Server{st: st, auth: au, audit: al, det: det, fed: fed, rest: rest, ToolMinTier: map[string]store.Tier{
		"kb_get": store.TierManaged, // full-text reads of confidential docs: managed only
	}}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type toolDef struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	InputSchema any    `json:"inputSchema"`
	// Risk is the F41 action risk (readonly / write / external /
	// exec); clients ignore unknown fields, so older agents keep
	// working while newer ones can show it.
	Risk string `json:"risk,omitempty"`
}

// builtinToolRisk is the static F41 risk of every built-in tool:
// they are all reads, so all readonly. A built-in that ever writes
// must declare its real risk here.
var builtinToolRisk = map[string]toolrisk.Risk{
	"whoami": toolrisk.RiskReadOnly, "kb_search": toolrisk.RiskReadOnly,
	"kb_get": toolrisk.RiskReadOnly, "kb_catalog": toolrisk.RiskReadOnly,
	"kb_entries": toolrisk.RiskReadOnly, "kb_structure": toolrisk.RiskReadOnly,
	"kb_section": toolrisk.RiskReadOnly, "kb_pack_list": toolrisk.RiskReadOnly,
	"kb_pack_get": toolrisk.RiskReadOnly,
}

var tools = []toolDef{
	{
		Name:        "kb_search",
		Description: "Search the enterprise knowledge base by keywords. Covers seeded documents and folder-indexed files; returns cited excerpts (file, section, pages). Call repeatedly with refined keywords, then use kb_get for a seeded document or kb_section for a folder document.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{
			"query": map[string]any{"type": "string", "description": "space-separated keywords"},
		}, "required": []string{"query"}},
	},
	{
		Name:        "kb_get",
		Description: "Read the full text of a knowledge-base document by id (managed-tier agents only for confidential documents).",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{
			"doc_id": map[string]any{"type": "string"},
		}, "required": []string{"doc_id"}},
	},
	{
		Name:        "kb_catalog",
		Description: "List the folder-indexed knowledge-base documents visible at your tier (the Wiki home): title, source folder, data level, page count and top-level sections. Start here, then read a document's semantic entries with kb_entries to judge relevance, then kb_structure and kb_section to drill down.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	},
	{
		Name:        "kb_entries",
		Description: "Read the FRAS semantic index entries of one folder document (the catalog layer): one entry per section with function, relations, applicability and hard constraints, tag coordinates (department/type/importance), and a source citation (file + section + pages). Read these before kb_structure when judging whether a document is relevant.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{
			"doc_id": map[string]any{"type": "string"},
		}, "required": []string{"doc_id"}},
	},
	{
		Name:        "kb_structure",
		Description: "Read one folder document's section tree: node id, title, page range and summary per section (no full text). Pick a node, then read it with kb_section.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{
			"doc_id": map[string]any{"type": "string"},
		}, "required": []string{"doc_id"}},
	},
	{
		Name:        "kb_section",
		Description: "Read the full text of one section of a folder document by node id (see kb_structure). The result is cited as file + section + pages.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{
			"doc_id":  map[string]any{"type": "string"},
			"node_id": map[string]any{"type": "string"},
		}, "required": []string{"doc_id", "node_id"}},
	},
	{
		Name:        "kb_pack_list",
		Description: "List the published curated knowledge packages visible at your tier: one package per work problem (onboarding, vendor qualification, …), each with its purpose, level, source count and version. A package is the curated entry point — read it with kb_pack_get, then drill down to the source sections with kb_structure and kb_section.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	},
	{
		Name:        "kb_pack_get",
		Description: "Read one published knowledge package by name or id: its synthesis (purpose, evidence usage, boundaries and conclusions, every conclusion backed by a citation), its source list, and the published synthesis of the packages it references. Citations name file + section + pages; use kb_section to read the cited original.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{
			"name": map[string]any{"type": "string", "description": "package name or id"},
		}, "required": []string{"name"}},
	},
	{
		Name:        "whoami",
		Description: "Return the identity, department and agent tier bound to the current token.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	},
}

// knowledgeTools are the company-knowledge readers a
// block_sensitive terminal loses entirely (backlog F38, slice 2):
// unlike the tier drop (which only caps the data level), the
// knowledge cut denies them at every level until remediation.
// kb_get is not listed: it is managed-only and the effective tier
// is already BYOA, so it is hidden and denied by the tier rule.
var knowledgeTools = map[string]bool{
	"kb_search": true, "kb_catalog": true, "kb_entries": true,
	"kb_structure": true, "kb_section": true,
	"kb_pack_list": true, "kb_pack_get": true,
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	h := r.Header.Get("Authorization")
	tok, user, ok := s.auth.ResolveToken(strings.TrimPrefix(h, "Bearer "))
	if !ok {
		writeRPCError(w, nil, -32001, "unauthorized")
		return
	}
	// F38 slice 2: a terminal under a plugin disposition
	// (downgrade / block_sensitive) is treated as BYOA for
	// authorization — the copy leaves the stored token untouched,
	// and every tier/level check below sees the effective tier.
	// F40 slice 2: the same ladder for a config-baseline
	// disposition. F45 slice 3: the same ladder for an egress
	// disposition.
	if pluginpol.DowngradesTier(s.st.PluginActionFor(user.ID, tok.AgentType)) ||
		pluginpol.DowngradesTier(s.st.ConfigActionFor(user.ID, tok.AgentType)) ||
		pluginpol.DowngradesTier(s.st.EgressActionFor(user.ID, tok.AgentType)) {
		cp := *tok
		cp.Tier = store.TierBYOA
		tok = &cp
	}
	var req rpcRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeRPCError(w, nil, -32700, "parse error")
		return
	}
	switch req.Method {
	case "initialize":
		writeRPCResult(w, req.ID, map[string]any{
			"protocolVersion": "2025-03-26",
			"capabilities":    map[string]any{"tools": map[string]any{}, "prompts": map[string]any{}},
			"serverInfo":      map[string]any{"name": "agentgate", "version": "0.1.0"},
		})
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "ping":
		writeRPCResult(w, req.ID, map[string]any{})
	case "tools/list":
		writeRPCResult(w, req.ID, map[string]any{"tools": s.listTools(r.Context(), tok, user)})
	case "tools/call", "prompts/get":
		// Traced calls (F16): the response is buffered so the
		// deferred span end can tell success from a JSON-RPC error
		// (MCP errors ride on HTTP 200).
		s.serveTraced(w, r, req, tok, user)
	case "prompts/list":
		writeRPCResult(w, req.ID, map[string]any{"prompts": s.listPrompts(tok, user)})
	default:
		writeRPCError(w, req.ID, -32601, "method not found")
	}
}

// rpcRecorder buffers one MCP JSON-RPC response. WriteHeader is
// swallowed and replayed by flush; responses are small single JSON
// objects, never a stream.
type rpcRecorder struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

func (r *rpcRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
}

func (r *rpcRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.body.Write(b)
}

func (r *rpcRecorder) flush() {
	r.ResponseWriter.WriteHeader(r.status)
	_, _ = r.ResponseWriter.Write(r.body.Bytes())
}

func toolNameFromParams(params json.RawMessage) string {
	var p struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return ""
	}
	return p.Name
}

// serveTraced runs a tool or prompt call behind one server span.
func (s *Server) serveTraced(w http.ResponseWriter, r *http.Request, req rpcRequest, tok *store.APIToken, user *store.User) {
	rec := &rpcRecorder{ResponseWriter: w}
	span := s.startTrace(r, req, tok, user)
	defer func() {
		s.endTrace(span, req, rec)
		rec.flush()
	}()
	switch req.Method {
	case "tools/call":
		s.callTool(rec, r, req, tok, user)
	case "prompts/get":
		s.getPrompt(rec, req, tok, user)
	}
}

func (s *Server) startTrace(r *http.Request, req rpcRequest, tok *store.APIToken, user *store.User) *otel.Span {
	if s.tracer == nil {
		return nil
	}
	parent, _ := otel.ParseTraceParent(r.Header.Get("traceparent"))
	return s.tracer.Start("mcp."+strings.Replace(req.Method, "/", ".", 1), parent,
		otel.StringAttr("agentgate.actor_id", user.ID),
		otel.StringAttr("agentgate.agent_type", tok.AgentType),
		otel.StringAttr("agentgate.tier", string(tok.Tier)),
		otel.StringAttr("agentgate.method", req.Method),
		otel.StringAttr("agentgate.tool", toolNameFromParams(req.Params)))
}

// endTrace finishes the span from the buffered JSON-RPC response:
// a body with an "error" member is an error span, anything else is
// OK. The tool name is metadata; arguments and results are never
// span attributes.
func (s *Server) endTrace(span *otel.Span, req rpcRequest, rec *rpcRecorder) {
	if span == nil {
		return
	}
	decision, status, msg := "allow", 1, ""
	var rpcErrCode int64
	var body struct {
		Error *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.body.Bytes(), &body); err == nil && body.Error != nil {
		decision, status, msg = "error", 2, "rpc_error"
		rpcErrCode = int64(body.Error.Code)
	}
	tool := toolNameFromParams(req.Params)
	attrs := []otel.Attr{
		otel.StringAttr("agentgate.tool", tool),
		otel.StringAttr("agentgate.decision", decision),
	}
	if body.Error != nil {
		attrs = append(attrs, otel.IntAttr("agentgate.rpc_error_code", rpcErrCode))
	}
	span.SetAttrs(attrs...)
	span.End(status, msg)
	if tr := s.tracer; tr != nil {
		switch req.Method {
		case "tools/call":
			tr.AddCounter("agentgate.mcp.tool_calls", 1, map[string]string{"tool": tool, "decision": decision})
		case "prompts/get":
			tr.AddCounter("agentgate.mcp.prompt_gets", 1, map[string]string{"decision": decision})
		}
	}
}

// listTools merges the built-in tools with federated upstream tools
// (backlog F6) and REST-adapted tools (backlog F7, exposed as
// "rest.<name>"). What a caller may use is decided once, here, by the
// same static rules tools/call applies (backlog F31): a tool whose
// minimum tier the caller does not meet is omitted from the list, so
// "invisible" and "uncallable" are the same set. Argument-dependent
// gates (the DLP scan and the data-level cap on a call's arguments)
// cannot be decided at list time and stay call-side only.
func (s *Server) listTools(ctx context.Context, tok *store.APIToken, user *store.User) []toolDef {
	out := []toolDef{}
	// F38 slice 2: a block_sensitive terminal loses the knowledge
	// tools entirely, so they must not be advertised either (list
	// and call agree, backlog F31). F40 slice 2: the same cut for
	// a config-baseline block_sensitive disposition. F45 slice 3:
	// the same cut for an egress block_sensitive disposition.
	knowledgeCut := pluginpol.BlocksKnowledge(s.st.PluginActionFor(user.ID, tok.AgentType)) ||
		pluginpol.BlocksKnowledge(s.st.ConfigActionFor(user.ID, tok.AgentType)) ||
		pluginpol.BlocksKnowledge(s.st.EgressActionFor(user.ID, tok.AgentType))
	for _, t := range tools {
		if !s.builtinToolVisible(tok, t.Name) {
			continue
		}
		if knowledgeCut && knowledgeTools[t.Name] {
			continue
		}
		t.Risk = string(builtinToolRisk[t.Name])
		out = append(out, t)
	}
	if s.fed != nil {
		for _, up := range s.fed.Enabled() {
			if !upstreamVisible(up, tok) {
				continue
			}
			uts, err := s.fed.ListTools(ctx, up)
			if err != nil {
				continue
			}
			for _, t := range uts {
				risk, _ := toolrisk.ParseRisk(up.ToolRisks[t.Name])
				out = append(out, toolDef{
					Name:        up.Name + "." + t.Name,
					Description: "[" + up.Name + "] " + t.Description,
					InputSchema: t.InputSchema,
					Risk:        string(risk),
				})
			}
		}
	}
	if s.rest != nil {
		for _, rt := range s.rest.Enabled() {
			if !restToolVisible(rt, tok) {
				continue
			}
			risk, _ := toolrisk.ParseRisk(rt.Risk)
			out = append(out, toolDef{
				Name:        "rest." + rt.Name,
				Description: "[REST] " + rt.Description,
				InputSchema: rt.InputSchema,
				Risk:        string(risk),
			})
		}
	}
	return out
}

// builtinToolVisible is the static (argument-independent) visibility
// rule for a built-in tool: a tool with a minimum tier above the
// caller's tier is hidden from tools/list and denied at tools/call.
// It is the single predicate both sides consult, so the list can
// never advertise a tool the call would refuse for tier reasons.
func (s *Server) builtinToolVisible(tok *store.APIToken, name string) bool {
	if min, ok := s.ToolMinTier[name]; ok && tierRank(tok.Tier) < tierRank(min) {
		return false
	}
	return true
}

// upstreamVisible and restToolVisible are the same static rule for
// federated (F6) and REST-adapted (F7) tools: enabled, and the
// caller's tier meets the upstream/tool minimum. tools/list and
// tools/call both consult them.
func upstreamVisible(up *store.UpstreamServer, tok *store.APIToken) bool {
	return up.Enabled && tierRank(tok.Tier) >= tierRank(up.MinTier)
}

func restToolVisible(rt *store.RESTTool, tok *store.APIToken) bool {
	return rt.Enabled && tierRank(tok.Tier) >= tierRank(rt.MinTier)
}

// argsDataPolicy applies the absolute data-policy gates on a
// call's arguments before the risk matrix runs: banned content is
// blocked outright, and arguments classified above the tool's (or
// upstream's) MaxDataLevel are never sent. These gates are absolute
// — a call that can never execute must not be suspended for a
// confirmation first. Built-in tools are exempt: their arguments are
// never sent anywhere (kb_search only filters results by tier), and
// unknown tools are left to the normal path. The dispatch functions
// repeat the same checks (defence in depth); this pre-check only
// changes what a confirmable call reports.
func (s *Server) argsDataPolicy(name string, args map[string]any) (blocked bool, reason string) {
	var cap store.DataLevel
	var capReason string
	if strings.HasPrefix(name, "rest.") {
		if s.rest == nil {
			return false, ""
		}
		rt, ok := s.rest.Tool(name[len("rest."):])
		if !ok {
			return false, ""
		}
		cap, capReason = rt.MaxDataLevel, "data_level_exceeds_tool"
	} else if i := strings.Index(name, "."); i > 0 {
		if s.fed == nil {
			return false, ""
		}
		up, ok := s.fed.Upstream(name[:i])
		if !ok {
			return false, ""
		}
		cap, capReason = up.MaxDataLevel, "data_level_exceeds_upstream"
	} else {
		return false, ""
	}
	argJSON, _ := json.Marshal(args)
	findings := s.det.Scan(string(argJSON))
	for _, f := range findings {
		if f.Category == guard.CatBanned {
			return true, "banned_content"
		}
	}
	if lvl := guard.Classify(findings); lvl > cap {
		return true, capReason
	}
	return false, ""
}

// toolTierVisible is the static tier rule tools/list and tools/call
// both apply (backlog F31): a tool whose minimum tier the caller
// does not meet is invisible, and the call is denied as an unknown
// tool. The risk gate consults it first so a tier denial never
// leaks through as a risk denial.
func (s *Server) toolTierVisible(name string, tok *store.APIToken) bool {
	if strings.HasPrefix(name, "rest.") {
		if s.rest == nil {
			return false
		}
		rt, ok := s.rest.Tool(name[len("rest."):])
		return ok && restToolVisible(rt, tok)
	}
	if i := strings.Index(name, "."); i > 0 {
		if s.fed == nil {
			return false
		}
		up, ok := s.fed.Upstream(name[:i])
		return ok && upstreamVisible(up, tok)
	}
	return s.builtinToolVisible(tok, name)
}

// statically readonly; REST tools carry their declared risk
// (undeclared means write, strict); federated tools take the
// admin-declared per-tool risk from the upstream record (undeclared
// means write). The second return is false for anything that is not
// a known tool — unknown tools keep their "unknown tool" answer from
// the normal path, so risk grading never changes what an unknown
// tool looks like. It replaces the F39 slice 2 stand-in that used
// the tool's data level as a proxy for "high-risk".
func (s *Server) toolRisk(name string) (toolrisk.Risk, bool) {
	if strings.HasPrefix(name, "rest.") {
		if s.rest == nil {
			return "", false
		}
		rt, ok := s.rest.Tool(name[len("rest."):])
		if !ok {
			return "", false
		}
		risk, _ := toolrisk.ParseRisk(rt.Risk)
		return risk, true
	}
	if i := strings.Index(name, "."); i > 0 {
		if s.fed == nil {
			return "", false
		}
		up, ok := s.fed.Upstream(name[:i])
		if !ok {
			return "", false
		}
		risk, _ := toolrisk.ParseRisk(up.ToolRisks[name[i+1:]])
		return risk, true
	}
	if risk, ok := builtinToolRisk[name]; ok {
		return risk, true
	}
	return "", false
}

// callFederatedTool forwards a "<namespace>.<tool>" call to its
// upstream after the platform gates: tier authorization, then a DLP
// scan of the arguments — banned content is blocked outright, and
// arguments classified above the upstream's MaxDataLevel are never
// sent (data classification outranks availability). The result gets
// the same DLP scan and BYOA redaction as built-in tools.
func (s *Server) callFederatedTool(w http.ResponseWriter, ctx context.Context, req rpcRequest, tok *store.APIToken, user *store.User, namespace, tool string, args map[string]any) {
	up, ok := s.fed.Upstream(namespace)
	if !ok || !up.Enabled {
		writeRPCError(w, req.ID, -32602, "unknown tool")
		return
	}
	fullName := namespace + "." + tool
	deny := func(reason string) {
		s.audit.Append(audit.Event{Actor: user.Username, ActorID: user.ID, AgentType: tok.AgentType, Tier: string(tok.Tier),
			Kind: "violation", Action: "tool_call_denied", Decision: "block",
			Detail: map[string]string{"tool": fullName, "upstream": namespace, "reason": reason}})
	}
	// A tool hidden from tools/list is indistinguishable from an
	// unknown tool at call time (F31): the denial must not leak
	// that the tool exists. The audit event still records the real
	// reason server-side, and the call-side check itself is not
	// relaxed — list filtering is only defence in depth.
	if !upstreamVisible(up, tok) {
		deny("tier_insufficient")
		writeRPCError(w, req.ID, -32602, "unknown tool")
		return
	}
	argJSON, _ := json.Marshal(args)
	findings := s.det.Scan(string(argJSON))
	for _, f := range findings {
		if f.Category == guard.CatBanned {
			deny("banned_content")
			writeRPCError(w, req.ID, -32004, "request blocked by data policy")
			return
		}
	}
	if lvl := guard.Classify(findings); lvl > up.MaxDataLevel {
		deny("data_level_exceeds_upstream")
		writeRPCError(w, req.ID, -32004, "request blocked by data policy")
		return
	}

	text, isErr, err := s.fed.CallTool(ctx, up, tool, args)
	if err != nil {
		s.audit.Append(audit.Event{Actor: user.Username, ActorID: user.ID, AgentType: tok.AgentType, Tier: string(tok.Tier),
			Kind: "tool_call", Action: fullName, Decision: "error",
			Detail: map[string]string{"tool": fullName, "upstream": namespace}})
		writeRPCError(w, req.ID, -32002, "upstream tool call failed")
		return
	}

	// DLP scan of tool output before it enters the model's context.
	findings = s.det.Scan(text)
	level := guard.Classify(findings)
	if tok.Tier == store.TierBYOA && level >= store.LevelConfidential {
		red, _ := guard.Redact(text, findings)
		text = red
	}

	s.audit.Append(audit.Event{Actor: user.Username, ActorID: user.ID, AgentType: tok.AgentType, Tier: string(tok.Tier),
		Kind: "tool_call", Action: fullName, DataLevel: level.String(), Decision: "allow",
		Detail: map[string]string{"tool": fullName, "upstream": namespace}})
	writeRPCResult(w, req.ID, map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isErr,
	})
}

// callRESTTool handles a "rest.<name>" call: the same platform gates
// as a federated call (tier authorization, then a DLP scan of the
// arguments — banned content is blocked outright, and arguments
// classified above the tool's MaxDataLevel are never sent), then the
// adapter translates the call into one HTTP request. Argument
// validation failures are -32602 (invalid params); transport failures
// are -32002. The result gets the same DLP scan and BYOA redaction as
// built-in tools.
func (s *Server) callRESTTool(w http.ResponseWriter, ctx context.Context, req rpcRequest, tok *store.APIToken, user *store.User, name string, args map[string]any) {
	rt, ok := s.rest.Tool(name)
	if !ok || !rt.Enabled {
		writeRPCError(w, req.ID, -32602, "unknown tool")
		return
	}
	fullName := "rest." + name
	deny := func(reason string) {
		s.audit.Append(audit.Event{Actor: user.Username, ActorID: user.ID, AgentType: tok.AgentType, Tier: string(tok.Tier),
			Kind: "violation", Action: "tool_call_denied", Decision: "block",
			Detail: map[string]string{"tool": fullName, "rest_tool": name, "reason": reason}})
	}
	// Same as federated tools (F31): hidden from the list means
	// indistinguishable from unknown at call time.
	if !restToolVisible(rt, tok) {
		deny("tier_insufficient")
		writeRPCError(w, req.ID, -32602, "unknown tool")
		return
	}
	argJSON, _ := json.Marshal(args)
	findings := s.det.Scan(string(argJSON))
	for _, f := range findings {
		if f.Category == guard.CatBanned {
			deny("banned_content")
			writeRPCError(w, req.ID, -32004, "request blocked by data policy")
			return
		}
	}
	if lvl := guard.Classify(findings); lvl > rt.MaxDataLevel {
		deny("data_level_exceeds_tool")
		writeRPCError(w, req.ID, -32004, "request blocked by data policy")
		return
	}

	text, isErr, err := s.rest.Call(ctx, rt, args)
	if err != nil {
		// Validation errors (missing/wrong-typed argument) are invalid
		// params; anything else is an upstream failure. The message
		// names the field, never its value.
		code := -32002
		msg := "upstream tool call failed"
		if errors.Is(err, restadapter.ErrValidation) {
			code, msg = -32602, err.Error()
		}
		s.audit.Append(audit.Event{Actor: user.Username, ActorID: user.ID, AgentType: tok.AgentType, Tier: string(tok.Tier),
			Kind: "tool_call", Action: fullName, Decision: "error",
			Detail: map[string]string{"tool": fullName, "rest_tool": name}})
		writeRPCError(w, req.ID, code, msg)
		return
	}

	// DLP scan of tool output before it enters the model's context.
	findings = s.det.Scan(text)
	level := guard.Classify(findings)
	if tok.Tier == store.TierBYOA && level >= store.LevelConfidential {
		red, _ := guard.Redact(text, findings)
		text = red
	}

	s.audit.Append(audit.Event{Actor: user.Username, ActorID: user.ID, AgentType: tok.AgentType, Tier: string(tok.Tier),
		Kind: "tool_call", Action: fullName, DataLevel: level.String(), Decision: "allow",
		Detail: map[string]string{"tool": fullName, "rest_tool": name}})
	writeRPCResult(w, req.ID, map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isErr,
	})
}

// confirmationHeader carries a confirmation id on the retry of a
// suspended call: the agent re-issues the same tools/call with
// this header after an admin approved it in the queue.
const confirmationHeader = "X-AgentGate-Confirmation"

func (s *Server) callTool(w http.ResponseWriter, r *http.Request, req rpcRequest, tok *store.APIToken, user *store.User) {
	var params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	_ = json.Unmarshal(req.Params, &params)

	// F41: the tool-risk gate runs before dispatch. Unknown tools
	// skip it (they keep their "unknown tool" answer from the
	// normal path), and tier-invisible tools skip it too, so a tier
	// denial never leaks through as a risk denial (backlog F31).
	// A known, visible tool's risk decides allow / deny / confirm
	// via the policy matrix. The F39 slice 2 stand-in that used
	// the tool's data level as a proxy for "high-risk" is replaced
	// by the real risk grade here: a suspect session's non-readonly
	// calls escalate inside the matrix (see toolrisk.Evaluate),
	// and reads stay available.
	if risk, known := s.toolRisk(params.Name); known && s.toolTierVisible(params.Name, tok) {
		// Absolute data-policy gates first: a call whose arguments
		// can never be sent must not be suspended for a
		// confirmation first.
		if blocked, reason := s.argsDataPolicy(params.Name, params.Arguments); blocked {
			s.audit.Append(audit.Event{Actor: user.Username, ActorID: user.ID, AgentType: tok.AgentType, Tier: string(tok.Tier),
				Kind: "violation", Action: "tool_call_denied", Decision: "block",
				Detail: map[string]string{"tool": params.Name, "reason": reason}})
			writeRPCError(w, req.ID, -32004, "request blocked by data policy")
			return
		}
		fp := toolrisk.FingerprintArgs(params.Arguments)
		if confID := r.Header.Get(confirmationHeader); confID != "" {
			// Retry of a suspended call: the confirmation must
			// be approved, unexpired and bound to this exact
			// call (tool + token + argument fingerprint).
			// Consumption is exactly-once; a failed consume is
			// a -32004, never a silent re-run. Approval does not
			// re-run the matrix (the approval itself is the
			// authorization), but dispatch below still applies
			// the tier, DLP and data-level gates to the call.
			consumed := s.confirms != nil
			if consumed {
				_, consumed = s.confirms.Consume(confID, params.Name, tok.ID, fp)
			}
			if !consumed {
				s.audit.Append(audit.Event{Actor: user.Username, ActorID: user.ID, AgentType: tok.AgentType, Tier: string(tok.Tier),
					Kind: "violation", Action: "tool_call_denied", Decision: "block",
					Detail: map[string]string{"tool": params.Name, "reason": "confirmation_invalid"}})
				writeRPCError(w, req.ID, -32004, "confirmation invalid or already used")
				return
			}
		} else {
			// The argument data level feeds the matrix; read-only
			// tools skip the scan (their decision never depends
			// on it).
			level := store.LevelPublic
			if risk != toolrisk.RiskReadOnly {
				argJSON, _ := json.Marshal(params.Arguments)
				level = guard.Classify(s.det.Scan(string(argJSON)))
			}
			suspect := s.injSuspicion != nil && s.injSuspicion.IsSuspect(tok.ID)
			switch toolrisk.Evaluate(risk, tok.Tier, level, suspect) {
			case toolrisk.DecisionDeny:
				s.audit.Append(audit.Event{Actor: user.Username, ActorID: user.ID, AgentType: tok.AgentType, Tier: string(tok.Tier),
					Kind: "violation", Action: "tool_call_denied", Decision: "block",
					Detail: map[string]string{"tool": params.Name, "risk": string(risk), "reason": "tool_risk_denied"}})
				writeRPCError(w, req.ID, -32004, "request blocked by data policy")
				return
			case toolrisk.DecisionConfirm:
				if s.confirms == nil {
					// Fail closed when the confirm path is not
					// wired: a call that needs a human must not
					// run without one.
					s.audit.Append(audit.Event{Actor: user.Username, ActorID: user.ID, AgentType: tok.AgentType, Tier: string(tok.Tier),
						Kind: "violation", Action: "tool_call_denied", Decision: "block",
						Detail: map[string]string{"tool": params.Name, "risk": string(risk), "reason": "confirmation_unavailable"}})
					writeRPCError(w, req.ID, -32004, "request blocked by data policy")
					return
				}
				conf, created := s.confirms.CreateOrReuse(params.Name, tok.ID, user.Username, risk, fp)
				if created {
					s.audit.Append(audit.Event{Actor: user.Username, ActorID: user.ID, AgentType: tok.AgentType, Tier: string(tok.Tier),
						Kind: "tool_call", Action: "tool_confirmation_created", Decision: "pending",
						Detail: map[string]string{"tool": params.Name, "risk": string(risk), "confirmation_id": conf.ID}})
				}
				payload, _ := json.Marshal(map[string]any{
					"confirmation_required": true, "confirmation_id": conf.ID,
					"tool": conf.Tool, "risk": string(conf.Risk),
					"expires_at": conf.ExpiresAt.Format(time.RFC3339)})
				writeRPCResult(w, req.ID, map[string]any{
					"content": []map[string]any{{"type": "text", "text": string(payload)}},
					"isError": false,
				})
				return
			}
		}
	}

	// REST-adapted tools ("rest.<name>", F7) take precedence over the
	// federated namespace dispatch below.
	if strings.HasPrefix(params.Name, "rest.") {
		if s.rest == nil {
			writeRPCError(w, req.ID, -32602, "unknown tool")
			return
		}
		s.callRESTTool(w, r.Context(), req, tok, user, params.Name[len("rest."):], params.Arguments)
		return
	}

	// Namespaced tools ("<upstream>.<tool>") are federated (F6).
	if i := strings.Index(params.Name, "."); i > 0 {
		if s.fed == nil {
			writeRPCError(w, req.ID, -32602, "unknown tool")
			return
		}
		s.callFederatedTool(w, r.Context(), req, tok, user, params.Name[:i], params.Name[i+1:], params.Arguments)
		return
	}

	// Tool-level authorization — the same static rule tools/list
	// applies (F31). A tool the caller cannot see is denied as an
	// unknown tool, never as "exists but forbidden".
	if !s.builtinToolVisible(tok, params.Name) {
		s.audit.Append(audit.Event{Actor: user.Username, ActorID: user.ID, AgentType: tok.AgentType, Tier: string(tok.Tier),
			Kind: "violation", Action: "tool_call_denied", Decision: "block",
			Detail: map[string]string{"tool": params.Name, "reason": "tier_insufficient"}})
		writeRPCError(w, req.ID, -32602, "unknown tool")
		return
	}

	// F38 slice 2: block_sensitive cuts sensitive capabilities
	// entirely — company-knowledge tools are denied at every data
	// level until the terminal remediates. (kb_get never reaches
	// this check: it is managed-only and the effective tier is
	// already BYOA, so the tier rule above denies it.) F40 slice
	// 2: the same cut for a config-baseline block_sensitive
	// disposition, audited under its own reason code so the two
	// cuts stay distinguishable. F45 slice 3: the same cut for
	// an egress block_sensitive disposition.
	pluginCut := pluginpol.BlocksKnowledge(s.st.PluginActionFor(user.ID, tok.AgentType))
	configCut := pluginpol.BlocksKnowledge(s.st.ConfigActionFor(user.ID, tok.AgentType))
	egressCut := pluginpol.BlocksKnowledge(s.st.EgressActionFor(user.ID, tok.AgentType))
	if (pluginCut || configCut || egressCut) && knowledgeTools[params.Name] {
		reason := "plugin_block_sensitive"
		if configCut && !pluginCut {
			reason = "config_block_sensitive"
		}
		if egressCut && !pluginCut && !configCut {
			reason = "egress_block_sensitive"
		}
		s.audit.Append(audit.Event{Actor: user.Username, ActorID: user.ID, AgentType: tok.AgentType, Tier: string(tok.Tier),
			Kind: "violation", Action: "tool_call_denied", Decision: "block",
			Detail: map[string]string{"tool": params.Name, "reason": reason}})
		writeRPCError(w, req.ID, -32004, "request blocked by data policy")
		return
	}

	var text string
	var isErr bool
	switch params.Name {
	case "whoami":
		b, _ := json.Marshal(map[string]any{
			"username": user.Username, "display_name": user.DisplayName,
			"department": user.Department, "agent_type": tok.AgentType, "tier": tok.Tier,
		})
		text = string(b)
	case "kb_search":
		q, _ := params.Arguments["query"].(string)
		maxLevel := kb.MaxLevelForTier(tok.Tier)
		var hits []folderkb.Hit
		s.st.Read(func(st *store.State) {
			for _, h := range kb.Search(st, q, maxLevel, 10) {
				hits = append(hits, folderkb.Hit{
					DocID: h.DocID, Title: h.Title, Level: h.Level,
					Score: h.Score, Excerpt: h.Excerpt, Source: "kb", Version: h.Version,
				})
			}
		})
		// Folder-indexed files (backlog F18) search alongside the
		// seeded documents, under the same level gate.
		if s.fk != nil {
			hits = append(hits, s.fk.Search(q, maxLevel, 10)...)
		}
		sort.Slice(hits, func(i, j int) bool {
			if hits[i].Score != hits[j].Score {
				return hits[i].Score > hits[j].Score
			}
			return hits[i].DocID < hits[j].DocID
		})
		if len(hits) > 10 {
			hits = hits[:10]
		}
		b, _ := json.Marshal(map[string]any{"hits": hits})
		text = string(b)
	case "kb_catalog":
		entries := []folderkb.CatalogEntry{}
		if s.fk != nil {
			entries = s.fk.Catalog(kb.MaxLevelForTier(tok.Tier))
		}
		b, _ := json.Marshal(map[string]any{"documents": entries})
		text = string(b)
	case "kb_entries":
		id, _ := params.Arguments["doc_id"].(string)
		var entries []semidx.Entry
		var found bool
		if s.semix != nil {
			entries, found = s.semix.Entries(id, kb.MaxLevelForTier(tok.Tier))
		}
		if !found {
			text, isErr = "document not found, has no semantic entries, or is not accessible at your tier", true
		} else {
			if entries == nil {
				entries = []semidx.Entry{}
			}
			b, _ := json.Marshal(map[string]any{"doc_id": id, "entries": entries})
			text = string(b)
		}
	case "kb_structure":
		id, _ := params.Arguments["doc_id"].(string)
		var tree *folderkb.Node
		var found bool
		if s.fk != nil {
			tree, found = s.fk.Structure(id, kb.MaxLevelForTier(tok.Tier))
		}
		if !found {
			text, isErr = "document not found or not accessible at your tier", true
		} else {
			b, _ := json.Marshal(map[string]any{
				"doc_id": id, "title": tree.Title, "pages": tree.EndPage, "tree": tree,
			})
			text = string(b)
		}
	case "kb_section":
		id, _ := params.Arguments["doc_id"].(string)
		nodeID, _ := params.Arguments["node_id"].(string)
		var sec *folderkb.Section
		var file string
		var found bool
		if s.fk != nil {
			sec, file, found = s.fk.Section(id, nodeID, kb.MaxLevelForTier(tok.Tier))
		}
		if !found {
			text, isErr = "document or section not found or not accessible at your tier", true
		} else {
			pages := strconv.Itoa(sec.StartPage)
			if sec.EndPage > sec.StartPage {
				pages = strconv.Itoa(sec.StartPage) + "-" + strconv.Itoa(sec.EndPage)
			}
			b, _ := json.Marshal(map[string]any{
				"doc_id": id, "file": file, "section": sec.Title,
				"pages": pages, "text": sec.Text,
			})
			text = string(b)
		}
	case "kb_pack_list":
		b, _ := json.Marshal(map[string]any{"packages": s.listKnowledgePackages(tok, user)})
		text = string(b)
	case "kb_pack_get":
		name, _ := params.Arguments["name"].(string)
		pkg, found := s.getKnowledgePackage(tok, user, name)
		if !found {
			text, isErr = "package not found or not accessible at your tier", true
		} else {
			b, _ := json.Marshal(pkg)
			text = string(b)
		}
	case "kb_get":
		id, _ := params.Arguments["doc_id"].(string)
		var doc *store.KBDoc
		var found bool
		s.st.Read(func(st *store.State) {
			doc, found = kb.Get(st, id, kb.MaxLevelForTier(tok.Tier))
		})
		if !found {
			text, isErr = "document not found or not accessible at your tier", true
		} else {
			b, _ := json.Marshal(map[string]any{
				"id": doc.ID, "title": doc.Title, "version": doc.Version,
				"level": doc.Level.String(), "content": doc.Content,
			})
			text = string(b)
		}
	default:
		writeRPCError(w, req.ID, -32602, "unknown tool")
		return
	}

	// DLP scan of tool output before it enters the model's context.
	findings := s.det.Scan(text)
	level := guard.Classify(findings)
	if tok.Tier == store.TierBYOA && level >= store.LevelConfidential {
		red, _ := guard.Redact(text, findings)
		text = red
	}

	s.audit.Append(audit.Event{Actor: user.Username, ActorID: user.ID, AgentType: tok.AgentType, Tier: string(tok.Tier),
		Kind: "tool_call", Action: params.Name, DataLevel: level.String(), Decision: "allow",
		Detail: map[string]string{"tool": params.Name}})
	writeRPCResult(w, req.ID, map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isErr,
	})
}

// ---- F22: curated knowledge packages ----

type packListEntry struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Level       string `json:"level"`
	Scope       string `json:"scope"`
	Version     int    `json:"published_version"`
	Sources     int    `json:"sources"`
	References  int    `json:"references"`
}

// listKnowledgePackages advertises the published packages the caller
// may use: status published, level at or below the caller's tier cap,
// and the caller's department in scope. Unpublished, above-tier and
// out-of-scope packages are indistinguishable from unknown ones.
func (s *Server) listKnowledgePackages(tok *store.APIToken, user *store.User) []packListEntry {
	maxLevel := kb.MaxLevelForTier(tok.Tier)
	out := []packListEntry{}
	s.st.Read(func(st *store.State) {
		for _, p := range st.KnowledgePackages {
			pub := p.Published()
			if pub == nil {
				continue
			}
			lvl, ok := store.ParseDataLevel(pub.Level)
			if !ok || lvl > maxLevel {
				continue
			}
			if !p.InScope(user.Department) {
				continue
			}
			out = append(out, packListEntry{ID: p.ID, Name: p.Name,
				Description: p.Description, Level: pub.Level, Scope: p.Scope,
				Version: p.PublishedVersion, Sources: len(pub.Sources),
				References: len(pub.References)})
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

type packSourceView struct {
	DocID  string `json:"doc_id"`
	NodeID string `json:"node_id,omitempty"`
	File   string `json:"file,omitempty"`
	Title  string `json:"title,omitempty"`
	Level  string `json:"level,omitempty"`
}

type packReferenceView struct {
	Name      string                  `json:"name"`
	Level     string                  `json:"level"`
	Synthesis string                  `json:"synthesis"`
	Citations []store.PackageCitation `json:"citations"`
}

type packGetResult struct {
	ID                 string                  `json:"id"`
	Name               string                  `json:"name"`
	Description        string                  `json:"description"`
	Level              string                  `json:"level"`
	Scope              string                  `json:"scope"`
	Version            int                     `json:"published_version"`
	Synthesis          string                  `json:"synthesis"`
	Citations          []store.PackageCitation `json:"citations"`
	Sources            []packSourceView        `json:"sources"`
	References         []packReferenceView     `json:"references"`
	WithheldReferences []string                `json:"withheld_references,omitempty"`
}

// getKnowledgePackage returns one published package for the caller,
// with its synthesis, citations and source list, plus the published
// synthesis of every package it references. A reference whose package
// was withdrawn or republished higher since this package was
// published is withheld by name instead of served — the package
// itself stays readable, the stale reference does not leak through.
func (s *Server) getKnowledgePackage(tok *store.APIToken, user *store.User, nameOrID string) (*packGetResult, bool) {
	var pkg *store.KnowledgePackage
	var pkgs map[string]*store.KnowledgePackage
	s.st.Read(func(st *store.State) {
		pkgs = st.KnowledgePackages
		for _, p := range st.KnowledgePackages {
			if p.ID == nameOrID || p.Name == nameOrID {
				cp := *p
				pkg = &cp
			}
		}
	})
	if pkg == nil {
		return nil, false
	}
	pub := pkg.Published()
	if pub == nil || !pkg.InScope(user.Department) {
		return nil, false
	}
	lvl, ok := store.ParseDataLevel(pub.Level)
	if !ok || lvl > kb.MaxLevelForTier(tok.Tier) {
		return nil, false
	}
	res := &packGetResult{ID: pkg.ID, Name: pkg.Name, Description: pkg.Description,
		Level: pub.Level, Scope: pkg.Scope, Version: pkg.PublishedVersion,
		Synthesis: pub.Content, Citations: pub.Citations,
		Sources: []packSourceView{}, References: []packReferenceView{}}
	for _, src := range pub.Sources {
		v := packSourceView{DocID: src.DocID, NodeID: src.NodeID}
		if s.fk != nil {
			if snap, ok := s.fk.Snapshot(src.DocID); ok {
				v.File, v.Title, v.Level = snap.RelPath, snap.Title, snap.Level.String()
			}
		}
		res.Sources = append(res.Sources, v)
	}
	for _, ref := range pub.References {
		name, rlevel, synthesis, cits, ok := knowpack.PublishedSynthesis(ref, pkgs, lvl)
		if !ok {
			withheld := ref
			s.st.Read(func(st *store.State) {
				if p, ok := st.KnowledgePackages[ref]; ok {
					withheld = p.Name
				}
			})
			res.WithheldReferences = append(res.WithheldReferences, withheld)
			continue
		}
		res.References = append(res.References, packReferenceView{
			Name: name, Level: rlevel, Synthesis: synthesis, Citations: cits})
	}
	return res, true
}

// ---- F8: prompt templates ----

type promptDef struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Arguments   []store.PromptArgument `json:"arguments"`
}

// listPrompts advertises the published templates the caller may use:
// status published, tier sufficient, and the caller's department in
// scope. Unpublished templates are never listed — an agent cannot
// discover a draft the way it cannot discover a hidden tool.
func (s *Server) listPrompts(tok *store.APIToken, user *store.User) []promptDef {
	var out []promptDef
	s.st.Read(func(st *store.State) {
		for _, t := range st.Prompts {
			if t.Status != "published" || t.Published() == nil {
				continue
			}
			if tierRank(tok.Tier) < tierRank(t.MinTier) {
				continue
			}
			if !t.InScope(user.Department) {
				continue
			}
			out = append(out, promptDef{Name: t.Name, Description: t.Description,
				Arguments: t.Published().Arguments})
		}
	})
	return out
}

// getPrompt renders a published prompt template with the caller's
// arguments. The version selector follows Portkey's references with
// one governance tightening: agents only ever receive the published
// version. "" / "@latest" / "@published" mean the published version;
// a numeric version must be the published one, otherwise the call
// fails — an unpublished version is never served, whatever the
// selector. The same gates as a tool call apply: tier authorization,
// then a DLP scan of the arguments (banned content is blocked, and
// arguments classified above the template's MaxDataLevel are never
// rendered), then a DLP scan of the rendered text with BYOA
// redaction before it enters the model's context.
func (s *Server) getPrompt(w http.ResponseWriter, req rpcRequest, tok *store.APIToken, user *store.User) {
	var params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
		Version   string         `json:"version"`
	}
	_ = json.Unmarshal(req.Params, &params)

	var tpl *store.PromptTemplate
	s.st.Read(func(st *store.State) {
		for _, t := range st.Prompts {
			if t.Name == params.Name {
				cp := *t
				tpl = &cp
			}
		}
	})
	// Unpublished or unknown templates are indistinguishable to the
	// caller: a draft's existence must not leak through prompts/get.
	if tpl == nil || tpl.Status != "published" || tpl.Published() == nil {
		writeRPCError(w, req.ID, -32602, "unknown prompt")
		return
	}
	deny := func(reason string) {
		s.audit.Append(audit.Event{Actor: user.Username, ActorID: user.ID, AgentType: tok.AgentType, Tier: string(tok.Tier),
			Kind: "violation", Action: "prompt_get_denied", Decision: "block",
			Detail: map[string]string{"prompt": tpl.Name, "reason": reason}})
	}
	// A prompt hidden from prompts/list is indistinguishable from
	// an unknown prompt at get time — the same "invisible means
	// uncallable" rule as tools (F31). The audit event still
	// records the real reason server-side.
	if tierRank(tok.Tier) < tierRank(tpl.MinTier) {
		deny("tier_insufficient")
		writeRPCError(w, req.ID, -32602, "unknown prompt")
		return
	}
	if !tpl.InScope(user.Department) {
		writeRPCError(w, req.ID, -32602, "unknown prompt")
		return
	}
	version := tpl.PublishedVersion
	switch sel := params.Version; sel {
	case "", "@latest", "@published":
		// Published version (already resolved above).
	case "@draft":
		writeRPCError(w, req.ID, -32602, "version not published")
		return
	default:
		n, err := strconv.Atoi(sel)
		if err != nil || n < 1 {
			writeRPCError(w, req.ID, -32602, "invalid version")
			return
		}
		if tpl.Version(n) == nil || n != tpl.PublishedVersion {
			writeRPCError(w, req.ID, -32602, "version not published")
			return
		}
		version = n
	}
	ver := tpl.Version(version)

	argJSON, _ := json.Marshal(params.Arguments)
	findings := s.det.Scan(string(argJSON))
	for _, f := range findings {
		if f.Category == guard.CatBanned {
			deny("banned_content")
			writeRPCError(w, req.ID, -32004, "request blocked by data policy")
			return
		}
	}
	if lvl := guard.Classify(findings); lvl > tpl.MaxDataLevel {
		deny("data_level_exceeds_template")
		writeRPCError(w, req.ID, -32004, "request blocked by data policy")
		return
	}

	text, err := store.RenderPrompt(ver, params.Arguments)
	if err != nil {
		writeRPCError(w, req.ID, -32602, err.Error())
		return
	}

	// DLP scan of the rendered prompt before it enters the model's
	// context (the template text itself is admin-authored, but
	// argument values come from the caller).
	findings = s.det.Scan(text)
	level := guard.Classify(findings)
	if tok.Tier == store.TierBYOA && level >= store.LevelConfidential {
		red, _ := guard.Redact(text, findings)
		text = red
	}

	s.audit.Append(audit.Event{Actor: user.Username, ActorID: user.ID, AgentType: tok.AgentType, Tier: string(tok.Tier),
		Kind: "prompt_get", Action: "prompts/get", DataLevel: level.String(), Decision: "allow",
		Detail: map[string]string{"prompt": tpl.Name, "version": strconv.Itoa(version)}})
	writeRPCResult(w, req.ID, map[string]any{
		"description": tpl.Description,
		"messages": []map[string]any{{
			"role":    "user",
			"content": map[string]any{"type": "text", "text": text},
		}},
	})
}

func tierRank(t store.Tier) int {
	if t == store.TierManaged {
		return 2
	}
	return 1
}

func writeRPCResult(w http.ResponseWriter, id json.RawMessage, result any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func writeRPCError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": code, "message": msg},
	})
}
