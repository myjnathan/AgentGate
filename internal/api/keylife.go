// Channel-key expiry reminders (backlog F44, slice 1): an admin-set
// expiry date per channel key, graded reminders (30 / 7 / 1 days,
// then expired) delivered through the F5 alert channel, and the
// expiry columns in the channel list that form the key asset view.
//
// A reminder never disables the key: F44 forbids cutting service on
// expiry — the admin must rotate the key or extend its date first
// (the rotation flow is a later slice). Reminder dedup is persisted
// on the key itself (ChannelKey.ReminderLevel), so restarts and
// repeated sweeps never re-alert the same level.
package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/myjnathan/agentgate/internal/audit"
	"github.com/myjnathan/agentgate/internal/keylife"
	"github.com/myjnathan/agentgate/internal/store"
)

// parseKeyExpiresAt parses an optional RFC3339 expiry timestamp. An
// empty string means the key never expires. The error strings are the
// ones the web UI already maps to localised messages (see ERR_EXACT).
func parseKeyExpiresAt(s string, now time.Time) (*time.Time, error) {
	if s == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil, errors.New("expires_at must be RFC3339")
	}
	if !t.After(now) {
		return nil, errors.New("expires_at must be in the future")
	}
	return &t, nil
}

// setChannelKeyExpires sets or clears the expiry date of one channel
// key. The body carries expires_at as an RFC3339 string, or null to
// clear. Setting a new date resets the reminder level, so the new
// lifecycle reminds from its first level again.
func (a *API) setChannelKeyExpires(w http.ResponseWriter, r *http.Request, u *store.User) {
	ch, idx, ok := a.channelKeyParams(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "channel or key not found")
		return
	}
	var in struct {
		ExpiresAt *string `json:"expires_at"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	var expiresAt *time.Time
	if in.ExpiresAt != nil {
		t, err := parseKeyExpiresAt(*in.ExpiresAt, time.Now())
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		expiresAt = t
	}
	a.st.WithLock(func(st *store.State) {
		if c, ok := st.Channels[ch.ID]; ok {
			c.Keys[idx].ExpiresAt = expiresAt
			c.Keys[idx].ReminderLevel = ""
		}
	})
	_ = a.st.Save()
	detail := map[string]string{"channel": ch.Name, "key_index": strconv.Itoa(idx),
		"key_masked": ch.Keys[idx].Masked}
	if expiresAt != nil {
		detail["key_expires_at"] = expiresAt.Format(time.RFC3339)
	} else {
		detail["key_expires_at"] = "cleared"
	}
	a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, Kind: "admin",
		Action: "channel_key_expires_set", Detail: detail})
	writeJSON(w, http.StatusOK, map[string]any{"index": idx})
}

// CheckKeyLife sweeps every channel key for due expiry reminders,
// writes one audit event per reminder (which the F5 alert dispatcher
// turns into a webhook alert), and persists the reminded level on
// each key so the same level is never alerted twice. now is explicit
// so tests can pin the clock; the server passes time.Now(). It
// returns how many reminders fired.
func (a *API) CheckKeyLife(now time.Time) int {
	a.keylifeMu.Lock()
	defer a.keylifeMu.Unlock()
	var reminders []keylife.Reminder
	a.st.Read(func(st *store.State) {
		for _, ch := range st.Channels {
			refs := make([]keylife.KeyRef, 0, len(ch.Keys))
			for i, k := range ch.Keys {
				refs = append(refs, keylife.KeyRef{ChannelID: ch.ID, ChannelName: ch.Name,
					Index: i, Masked: k.Masked, ExpiresAt: k.ExpiresAt, ReminderLevel: k.ReminderLevel})
			}
			reminders = append(reminders, keylife.Check(refs, now)...)
		}
	})
	if len(reminders) == 0 {
		return 0
	}
	a.st.WithLock(func(st *store.State) {
		for _, r := range reminders {
			if c, ok := st.Channels[r.ChannelID]; ok && r.Index < len(c.Keys) {
				c.Keys[r.Index].ReminderLevel = r.Level
			}
		}
	})
	_ = a.st.Save()
	for _, r := range reminders {
		a.audit.Append(audit.Event{Actor: "system", Kind: "keylife", Action: "channel_key_expiring",
			Channel: r.ChannelName,
			Detail: map[string]string{"channel": r.ChannelName, "key_index": strconv.Itoa(r.Index),
				"masked": r.Masked, "level": r.Level, "days_left": strconv.Itoa(r.DaysLeft),
				"expires_at": r.ExpiresAt.Format(time.RFC3339)}})
	}
	return len(reminders)
}

// checkKeyLife runs the reminder sweep on demand (admin-triggered,
// e.g. after setting an expiry date) and reports how many reminders
// fired.
func (a *API) checkKeyLife(w http.ResponseWriter, r *http.Request, u *store.User) {
	n := a.CheckKeyLife(time.Now())
	writeJSON(w, http.StatusOK, map[string]any{"reminded": n})
}
