// Package api — the pending high-risk tool-call confirmation queue
// (backlog F41, slice 1).
//
// When the tool-risk matrix suspends a call, the call waits here as
// a confirmation record (tool + token + argument fingerprint +
// risk, never the arguments themselves). An admin lists the queue,
// approves or denies a record; approval authorizes exactly one
// execution of the bound call, which the agent triggers by re-issuing
// the same tools/call with the confirmation id in the
// X-AgentGate-Confirmation header. Records live 5 minutes and then
// expire lazily; the store is in-memory, so a restart drops the
// queue. All decisions are audited; the management-UI page for this
// queue and the employee-side channel (the /mine endpoints, decided
// with the agent token) land in slice 2.
package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/myjnathan/agentgate/internal/audit"
	"github.com/myjnathan/agentgate/internal/store"
	"github.com/myjnathan/agentgate/internal/toolrisk"
)

// confirmationView is the admin-facing confirmation shape: identity
// and decision metadata only, never the call arguments (only their
// fingerprint, which cannot be reversed into the arguments).
type confirmationView struct {
	ID              string        `json:"id"`
	Tool            string        `json:"tool"`
	Actor           string        `json:"actor"`
	Risk            toolrisk.Risk `json:"risk"`
	ArgsFingerprint string        `json:"args_fingerprint"`
	Status          string        `json:"status"`
	CreatedAt       string        `json:"created_at"`
	ExpiresAt       string        `json:"expires_at"`
	DecidedBy       string        `json:"decided_by,omitempty"`
	DecidedAt       string        `json:"decided_at,omitempty"`
}

func toConfirmationView(c *toolrisk.Confirmation) confirmationView {
	v := confirmationView{ID: c.ID, Tool: c.Tool, Actor: c.Actor, Risk: c.Risk,
		ArgsFingerprint: c.ArgsFingerprint, Status: c.Status,
		CreatedAt: c.CreatedAt.Format("2006-01-02T15:04:05Z07:00"),
		ExpiresAt: c.ExpiresAt.Format("2006-01-02T15:04:05Z07:00"),
		DecidedBy: c.DecidedBy}
	if c.DecidedAt != nil {
		v.DecidedAt = c.DecidedAt.Format("2006-01-02T15:04:05Z07:00")
	}
	return v
}

// ---- employee channel (backlog F41, slice 2) ----
//
// A managed agent's employee decides their own agent's suspended
// calls — from the ag-guard loopback page, or any client holding the
// agent token — without needing an admin. The endpoints below are
// scoped to the caller's own records: a token caller only sees and
// decides confirmations bound to that token; a web-session caller
// only sees and decides records whose actor is their username.
// Only pending records are listed: the queue is a short-lived hold,
// not a history view (the admin queue lists every state).

// callerToken resolves an agent API token from the request. It is
// tried before the session: the two token spaces are disjoint
// (session tokens never resolve as agent tokens), so there is no
// ambiguity about which identity decided.
func (a *API) callerToken(r *http.Request) (*store.APIToken, *store.User, bool) {
	h := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if h == "" {
		return nil, nil, false
	}
	return a.auth.ResolveToken(h)
}

func (a *API) listMineConfirmations(w http.ResponseWriter, r *http.Request, u *store.User) {
	if a.confirms == nil {
		writeErr(w, http.StatusServiceUnavailable, "tool confirmations not configured")
		return
	}
	out := []confirmationView{}
	if tok, _, ok := a.callerToken(r); ok {
		for _, c := range a.confirms.List() {
			if c.Status == toolrisk.StatusPending && c.TokenID == tok.ID {
				out = append(out, toConfirmationView(c))
			}
		}
	} else {
		for _, c := range a.confirms.List() {
			if c.Status == toolrisk.StatusPending && c.Actor == u.Username {
				out = append(out, toConfirmationView(c))
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"confirmations": out})
}

// decideMineConfirmation is the employee-side approve/deny: the
// caller must own the record (same token, or same actor for a web
// session). The decision is audited with channel "employee" so it
// can be told apart from an admin-queue decision.
func (a *API) decideMineConfirmation(action string) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request, u *store.User) {
		if a.confirms == nil {
			writeErr(w, http.StatusServiceUnavailable, "tool confirmations not configured")
			return
		}
		id := r.PathValue("id")
		rec, ok := a.confirms.Get(id)
		if !ok {
			writeErr(w, http.StatusBadRequest, "confirmation not found or not pending")
			return
		}
		decidedBy := u.Username
		if tok, tu, ok := a.callerToken(r); ok {
			if rec.TokenID != tok.ID {
				writeErr(w, http.StatusForbidden, "not your confirmation")
				return
			}
			decidedBy = tu.Username
		} else if rec.Actor != u.Username {
			writeErr(w, http.StatusForbidden, "not your confirmation")
			return
		}
		var body struct {
			Note string `json:"note"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		var decided *toolrisk.Confirmation
		switch action {
		case "approve":
			decided, ok = a.confirms.Approve(id, decidedBy)
		case "deny":
			decided, ok = a.confirms.Deny(id, decidedBy)
		}
		if !ok {
			writeErr(w, http.StatusBadRequest, "confirmation not found or not pending")
			return
		}
		verb, decision := "tool_confirmation_approved", "allow"
		if action == "deny" {
			verb, decision = "tool_confirmation_denied", "block"
		}
		a.audit.Append(audit.Event{Actor: decidedBy, ActorID: u.ID, Kind: "tool_call",
			Action: verb, Decision: decision,
			Detail: map[string]string{"confirmation_id": decided.ID, "tool": decided.Tool,
				"risk": string(decided.Risk), "actor": decided.Actor, "note": body.Note,
				"channel": "employee"}})
		writeJSON(w, http.StatusOK, map[string]any{"confirmation": toConfirmationView(decided)})
	}
}

func (a *API) listConfirmations(w http.ResponseWriter, r *http.Request, u *store.User) {
	if a.confirms == nil {
		writeErr(w, http.StatusServiceUnavailable, "tool confirmations not configured")
		return
	}
	out := []confirmationView{}
	for _, c := range a.confirms.List() {
		out = append(out, toConfirmationView(c))
	}
	writeJSON(w, http.StatusOK, map[string]any{"confirmations": out})
}

func (a *API) approveConfirmation(w http.ResponseWriter, r *http.Request, u *store.User) {
	if a.confirms == nil {
		writeErr(w, http.StatusServiceUnavailable, "tool confirmations not configured")
		return
	}
	id := r.PathValue("id")
	var body struct {
		Note string `json:"note"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	rec, ok := a.confirms.Approve(id, u.Username)
	if !ok {
		writeErr(w, http.StatusBadRequest, "confirmation not found or not pending")
		return
	}
	a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, Kind: "tool_call",
		Action: "tool_confirmation_approved", Decision: "allow",
		Detail: map[string]string{"confirmation_id": rec.ID, "tool": rec.Tool,
			"risk": string(rec.Risk), "actor": rec.Actor, "note": body.Note}})
	writeJSON(w, http.StatusOK, map[string]any{"confirmation": toConfirmationView(rec)})
}

func (a *API) denyConfirmation(w http.ResponseWriter, r *http.Request, u *store.User) {
	if a.confirms == nil {
		writeErr(w, http.StatusServiceUnavailable, "tool confirmations not configured")
		return
	}
	id := r.PathValue("id")
	var body struct {
		Note string `json:"note"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	rec, ok := a.confirms.Deny(id, u.Username)
	if !ok {
		writeErr(w, http.StatusBadRequest, "confirmation not found or not pending")
		return
	}
	a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, Kind: "tool_call",
		Action: "tool_confirmation_denied", Decision: "block",
		Detail: map[string]string{"confirmation_id": rec.ID, "tool": rec.Tool,
			"risk": string(rec.Risk), "actor": rec.Actor, "note": body.Note}})
	writeJSON(w, http.StatusOK, map[string]any{"confirmation": toConfirmationView(rec)})
}

// SetConfirmations wires the in-memory confirmation store shared
// with the MCP server (backlog F41); nil when the API runs without
// one (tests), in which case the queue endpoints answer 503.
func (a *API) SetConfirmations(c *toolrisk.Confirmations) {
	a.confirms = c
}
