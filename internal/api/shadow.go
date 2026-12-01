package api

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/myjnathan/agentgate/internal/audit"
	"github.com/myjnathan/agentgate/internal/shadow"
	"github.com/myjnathan/agentgate/internal/store"
)

// Shadow AI discovery (backlog F43 slice 1): the admin view of
// agents found on enrolled machines that are not themselves
// enrolled. A detection is unmanaged when no Terminal record exists
// for the same user with that agent type — the enrolled agent
// itself never shows up here, and an agent that gets enrolled
// disappears from this list (the managed check reads the live
// record set). Detections are the sidecar's latest scan only: an
// uninstalled agent stops being reported and drops out.

// shadowAgentRow is one unmanaged detection on one terminal.
type shadowAgentRow struct {
	UserID            string    `json:"user_id"`
	Username          string    `json:"username"`
	Department        string    `json:"department"`
	AgentID           string    `json:"agent_id"`
	AgentName         string    `json:"agent_name"`
	Version           string    `json:"version,omitempty"`
	Evidence          string    `json:"evidence"`
	TerminalID        string    `json:"terminal_id"`
	TerminalAgentType string    `json:"terminal_agent_type"`
	LastSeen          time.Time `json:"last_seen"`
}

type shadowAgentCount struct {
	AgentID   string `json:"agent_id"`
	AgentName string `json:"agent_name"`
	Count     int    `json:"count"`
}

// shadowDismissalRow is one admin false-positive mark (backlog F43
// slice 2), with Live telling whether the detection is still
// present on that terminal. A dismissal whose agent was
// uninstalled (Live false) still lists, so an admin can review
// and restore it; nothing is hidden that cannot be brought back.
type shadowDismissalRow struct {
	TerminalID string    `json:"terminal_id"`
	AgentID    string    `json:"agent_id"`
	AgentName  string    `json:"agent_name"`
	Username   string    `json:"username"`
	Department string    `json:"department"`
	By         string    `json:"by"`
	At         time.Time `json:"at"`
	Reason     string    `json:"reason,omitempty"`
	Live       bool      `json:"live"`
}

// isManagedAgent reports whether the user already has an enrolled
// terminal of this agent type — the detection is then the managed
// agent itself, not shadow AI.
func isManagedAgent(st *store.State, userID, agentID string) bool {
	for _, t := range st.Terminals {
		if t.UserID == userID && t.AgentType == agentID {
			return true
		}
	}
	return false
}

// GET /api/shadow-agents — the unmanaged-agent list (backlog F43).
// Filters: agent_id, department. Sorted by last seen, newest
// first, then agent id. Only admins; the rows carry no paths or
// machine details beyond what the terminal inventory already
// shows. Dismissed detections (slice 2) are excluded from
// shadow_agents and listed under "dismissed" instead, so the
// admin can review and restore them.
func (a *API) listShadowAgents(w http.ResponseWriter, r *http.Request, u *store.User) {
	q := r.URL.Query()
	agentFilter := q.Get("agent_id")
	deptFilter := q.Get("department")
	var rows []shadowAgentRow
	var dismissed []shadowDismissalRow
	a.st.Read(func(st *store.State) {
		for _, t := range st.Terminals {
			if deptFilter != "" && t.Department != deptFilter {
				continue
			}
			for _, d := range t.ShadowAgents {
				if agentFilter != "" && d.AgentID != agentFilter {
					continue
				}
				if isManagedAgent(st, t.UserID, d.AgentID) {
					continue
				}
				if _, ok := st.ShadowDismissals[store.ShadowDismissalKey(t.ID, d.AgentID)]; ok {
					continue
				}
				rows = append(rows, shadowAgentRow{
					UserID: t.UserID, Username: t.Username, Department: t.Department,
					AgentID: d.AgentID, AgentName: d.Name, Version: d.Version,
					Evidence: d.Evidence, TerminalID: t.ID, TerminalAgentType: t.AgentType,
					LastSeen: t.LastSeen,
				})
			}
		}
		for _, d := range st.ShadowDismissals {
			if agentFilter != "" && d.AgentID != agentFilter {
				continue
			}
			if deptFilter != "" && d.Department != deptFilter {
				continue
			}
			live := false
			if rec := st.Terminals[d.TerminalID]; rec != nil {
				for _, det := range rec.ShadowAgents {
					if det.AgentID == d.AgentID {
						live = true
						break
					}
				}
			}
			dismissed = append(dismissed, shadowDismissalRow{
				TerminalID: d.TerminalID, AgentID: d.AgentID, AgentName: d.AgentName,
				Username: d.Username, Department: d.Department, By: d.By, At: d.At,
				Reason: d.Reason, Live: live,
			})
		}
	})
	sort.Slice(rows, func(i, j int) bool {
		if !rows[i].LastSeen.Equal(rows[j].LastSeen) {
			return rows[i].LastSeen.After(rows[j].LastSeen)
		}
		return rows[i].AgentID < rows[j].AgentID
	})
	if rows == nil {
		rows = []shadowAgentRow{}
	}
	sort.Slice(dismissed, func(i, j int) bool {
		if !dismissed[i].At.Equal(dismissed[j].At) {
			return dismissed[i].At.After(dismissed[j].At)
		}
		return dismissed[i].AgentID < dismissed[j].AgentID
	})
	if dismissed == nil {
		dismissed = []shadowDismissalRow{}
	}
	byAgent := map[string]*shadowAgentCount{}
	for _, row := range rows {
		c, ok := byAgent[row.AgentID]
		if !ok {
			c = &shadowAgentCount{AgentID: row.AgentID, AgentName: row.AgentName}
			byAgent[row.AgentID] = c
		}
		c.Count++
	}
	counts := make([]shadowAgentCount, 0, len(byAgent))
	for _, c := range byAgent {
		counts = append(counts, *c)
	}
	sort.Slice(counts, func(i, j int) bool {
		if counts[i].Count != counts[j].Count {
			return counts[i].Count > counts[j].Count
		}
		return counts[i].AgentID < counts[j].AgentID
	})
	writeJSON(w, http.StatusOK, map[string]any{"shadow_agents": rows, "by_agent": counts, "dismissed": dismissed})
}

// POST /api/shadow-agents/dismiss — mark one unmanaged detection
// as a false positive (backlog F43 slice 2). The row disappears
// from the unmanaged list until restored. Only admins. The
// dismissal is idempotent: dismissing an already-dismissed row
// returns the stored record with already=true. The reason is the
// admin's own note, capped at 200 characters; it is stored on the
// dismissal record, not in the audit detail.
func (a *API) dismissShadowAgent(w http.ResponseWriter, r *http.Request, u *store.User) {
	var in struct {
		TerminalID string `json:"terminal_id"`
		AgentID    string `json:"agent_id"`
		Reason     string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	if in.TerminalID == "" || in.AgentID == "" {
		writeErr(w, http.StatusBadRequest, "terminal_id and agent_id required")
		return
	}
	if len(in.Reason) > 200 {
		writeErr(w, http.StatusBadRequest, "reason too long")
		return
	}
	var d *store.ShadowDismissal
	var already, found bool
	a.st.WithLock(func(st *store.State) {
		rec := st.Terminals[in.TerminalID]
		if rec == nil {
			return
		}
		var det *shadow.DetectedAgent
		for i := range rec.ShadowAgents {
			if rec.ShadowAgents[i].AgentID == in.AgentID {
				det = &rec.ShadowAgents[i]
				break
			}
		}
		if det == nil || isManagedAgent(st, rec.UserID, in.AgentID) {
			return
		}
		found = true
		key := store.ShadowDismissalKey(in.TerminalID, in.AgentID)
		if old, ok := st.ShadowDismissals[key]; ok {
			d = old
			already = true
			return
		}
		if st.ShadowDismissals == nil {
			st.ShadowDismissals = map[string]*store.ShadowDismissal{}
		}
		d = &store.ShadowDismissal{
			TerminalID: in.TerminalID, AgentID: in.AgentID, AgentName: det.Name,
			Username: rec.Username, Department: rec.Department,
			By: u.Username, At: time.Now().UTC(), Reason: strings.TrimSpace(in.Reason),
		}
		st.ShadowDismissals[key] = d
	})
	if !found {
		writeErr(w, http.StatusNotFound, "shadow detection not found")
		return
	}
	if !already {
		_ = a.st.Save()
		a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, AgentType: "",
			Kind: "terminal", Action: "shadow_agent_dismissed", Decision: "allow",
			Detail: map[string]string{"shadow_agent": d.AgentID, "agent_name": d.AgentName}})
	}
	writeJSON(w, http.StatusOK, map[string]any{"dismissed": d, "already": already})
}

// POST /api/shadow-agents/restore — lift a false-positive mark so
// the detection shows in the unmanaged list again (backlog F43
// slice 2). Only admins. Restoring a record that was never
// dismissed is a 404.
func (a *API) restoreShadowAgent(w http.ResponseWriter, r *http.Request, u *store.User) {
	var in struct {
		TerminalID string `json:"terminal_id"`
		AgentID    string `json:"agent_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	if in.TerminalID == "" || in.AgentID == "" {
		writeErr(w, http.StatusBadRequest, "terminal_id and agent_id required")
		return
	}
	var d *store.ShadowDismissal
	a.st.WithLock(func(st *store.State) {
		key := store.ShadowDismissalKey(in.TerminalID, in.AgentID)
		if old, ok := st.ShadowDismissals[key]; ok {
			d = old
			delete(st.ShadowDismissals, key)
		}
	})
	if d == nil {
		writeErr(w, http.StatusNotFound, "shadow dismissal not found")
		return
	}
	_ = a.st.Save()
	a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, AgentType: "",
		Kind: "terminal", Action: "shadow_agent_restored", Decision: "allow",
		Detail: map[string]string{"shadow_agent": d.AgentID, "agent_name": d.AgentName}})
	writeJSON(w, http.StatusOK, map[string]any{"restored": d})
}
