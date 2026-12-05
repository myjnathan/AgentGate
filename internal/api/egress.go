package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/myjnathan/agentgate/internal/audit"
	"github.com/myjnathan/agentgate/internal/egress"
	"github.com/myjnathan/agentgate/internal/store"
)

// Terminal egress allowlist (backlog F45, slice 1): the manual
// entries an admin maintains plus the hosts derived from the
// channel registry. Channel entries are computed at read time and
// never stored, so the two registries can never disagree about
// which model endpoints exist.

// egressEffective returns the list the server and the sidecar
// actually enforce for this state: manual entries plus the hosts of
// the enabled channels. A disabled policy yields no list at all —
// the caller must treat that as "feature off", not "deny all".
func egressEffective(st *store.State) []egress.Entry {
	pol := egress.PolicyOrDefault(st.EgressPolicy)
	var urls []string
	for _, ch := range st.Channels {
		if ch.Disabled {
			continue
		}
		urls = append(urls, ch.BaseURL)
	}
	return egress.EffectiveEntries(pol, urls)
}

// egressView is the GET/PUT response shape: the stored manual
// policy plus the effective list (manual + channel-derived).
// Action is the effective disposition (the policy's action, or
// the downgrade default when unset — slice 3).
type egressView struct {
	Enabled   bool           `json:"enabled"`
	Entries   []egress.Entry `json:"entries"`
	Effective []egress.Entry `json:"effective"`
	Action    string         `json:"action"`
	UpdatedAt *time.Time     `json:"updated_at,omitempty"`
	UpdatedBy string         `json:"updated_by,omitempty"`
}

func egressViewOf(st *store.State) egressView {
	pol := egress.PolicyOrDefault(st.EgressPolicy)
	entries := pol.Entries
	if entries == nil {
		entries = []egress.Entry{}
	}
	eff := egressEffective(st)
	if eff == nil {
		eff = []egress.Entry{}
	}
	v := egressView{Enabled: pol.Enabled, Entries: entries, Effective: eff,
		Action: egress.ActionOrDefault(pol), UpdatedBy: pol.UpdatedBy}
	if !pol.UpdatedAt.IsZero() {
		t := pol.UpdatedAt
		v.UpdatedAt = &t
	}
	return v
}

// GET /api/egress — the stored manual policy plus the effective
// allowlist (manual + channel-derived hosts, each entry labelled
// with its source).
func (a *API) getEgress(w http.ResponseWriter, r *http.Request, u *store.User) {
	var v egressView
	a.st.Read(func(st *store.State) { v = egressViewOf(st) })
	writeJSON(w, http.StatusOK, v)
}

// PUT /api/egress — replace the manual policy. Both fields are
// optional and omitted fields keep their current value, so a client
// that only flips the switch cannot wipe the entries by accident.
// Channel-derived entries are computed, never stored: an entry with
// source "channel" is rejected.
func (a *API) putEgress(w http.ResponseWriter, r *http.Request, u *store.User) {
	var in struct {
		Enabled *bool           `json:"enabled"`
		Entries *[]egress.Entry `json:"entries"`
		Action  *string         `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	var view egressView
	err := func() error {
		var putErr error
		a.st.WithLock(func(st *store.State) {
			pol := egress.PolicyOrDefault(st.EgressPolicy)
			if in.Enabled != nil {
				pol.Enabled = *in.Enabled
			}
			if in.Action != nil {
				pol.Action = *in.Action
			}
			if in.Entries != nil {
				for _, e := range *in.Entries {
					if e.Source == egress.SourceChannel {
						putErr = errEgressChannelEntry
						return
					}
				}
				entries := append([]egress.Entry(nil), *in.Entries...)
				for i := range entries {
					entries[i].Source = egress.SourceManual
				}
				pol.Entries = entries
			}
			if err := egress.ValidatePolicy(pol); err != nil {
				putErr = err
				return
			}
			pol.UpdatedAt = time.Now()
			pol.UpdatedBy = u.Username
			st.EgressPolicy = &pol
			view = egressViewOf(st)
		})
		return putErr
	}()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = a.st.Save()
	a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, Kind: "egress",
		Action: "egress_policy_updated", Decision: "allow",
		Detail: map[string]string{
			"entries": strconv.Itoa(len(view.Entries)),
			"enabled": strconv.FormatBool(view.Enabled),
		}})
	writeJSON(w, http.StatusOK, view)
}

var errEgressChannelEntry = errors.New("channel entries are derived from channels, not stored")
