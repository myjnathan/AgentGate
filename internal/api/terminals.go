package api

import (
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/myjnathan/agentgate/internal/attest"
	"github.com/myjnathan/agentgate/internal/audit"
	"github.com/myjnathan/agentgate/internal/egress"
	"github.com/myjnathan/agentgate/internal/exception"
	"github.com/myjnathan/agentgate/internal/pluginpol"
	"github.com/myjnathan/agentgate/internal/shadow"
	"github.com/myjnathan/agentgate/internal/store"
	"github.com/myjnathan/agentgate/internal/terminal"
)

// Terminal inventory (backlog F23): the platform side of continuous
// attestation. A sidecar heartbeat upserts one Terminal record per
// (user, agent type); drift is judged by the same F14 appraisal
// policy that judges login-time reports, so a terminal that falls
// behind shows up red in the admin list without waiting for its
// next login.

// SetSidecarPolicy wires the policy snapshot the sidecar caches
// (backlog F23): the gateway's banned/custom words, dry-run flag and
// offline max level. Set by cmd/agentgate from the gateway policy;
// unset means the snapshot endpoint reports unavailable.
func (a *API) SetSidecarPolicy(fn func() terminal.PolicySnapshot) {
	a.sidecarPolicyFn = fn
}

// POST /api/terminals/heartbeat — one sidecar heartbeat.
//
// Authenticated by API token (or, for manual use, a web session).
// The agent type and tier come from the bearer token when one is
// present — a heartbeat can only describe the agent that holds the
// token — and fall back to the body's agent_type for session calls.
// Drift transitions and offline backfills are audited; the heartbeat
// itself is not, or the audit log would be one heartbeat per minute
// per terminal.
func (a *API) terminalHeartbeat(w http.ResponseWriter, r *http.Request, u *store.User) {
	var hb terminal.Heartbeat
	if err := json.NewDecoder(r.Body).Decode(&hb); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	if err := hb.Validate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	agentType := hb.AgentType
	tier := ""
	if tok, _, ok := a.auth.ResolveToken(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")); ok {
		agentType = tok.AgentType
		tier = string(tok.Tier)
	}
	if agentType == "" {
		writeErr(w, http.StatusBadRequest, "agent_type required")
		return
	}
	hb.AgentType = agentType
	now := time.Now()
	var rec *terminal.Terminal
	var prevDrift []string
	var prevPluginAction string
	var prevPluginReasons []string
	var prevPluginUnknown []string
	var prevConfigAction string
	var prevConfigDrift []string
	var prevEgressDrift string
	var prevEgressConnDrift []string
	var prevEgressAction string
	var newConnHosts []string
	var egressActionChanged, egressDriftChanged bool
	var prevShadow []shadow.DetectedAgent
	var newShadow []shadow.DetectedAgent
	var pluginUnknown []string
	var pluginActionChanged, pluginReasonsChanged, pluginUnknownChanged bool
	var configActionChanged, configDriftChanged bool
	isNew := false
	a.st.WithLock(func(st *store.State) {
		for _, t := range st.Terminals {
			if t.UserID == u.ID && t.AgentType == agentType {
				rec = t
				break
			}
		}
		if rec == nil {
			rec = &terminal.Terminal{ID: store.NewID("term"), UserID: u.ID, Username: u.Username,
				Department: u.Department, AgentType: agentType, FirstSeen: now}
			st.Terminals[rec.ID] = rec
			isNew = true
		}
		prevDrift = append([]string(nil), rec.DriftReasons...)
		prevEgressDrift = rec.EgressDrift
		prevEgressConnDrift = append([]string(nil), rec.EgressConnDrift...)
		prevEgressAction = rec.EgressAction
		prevPluginAction = rec.PluginAction
		prevPluginReasons = append([]string(nil), rec.PluginReasons...)
		prevPluginUnknown = append([]string(nil), rec.PluginUnknown...)
		prevConfigAction = rec.ConfigAction
		prevConfigDrift = append([]string(nil), rec.ConfigDrift...)
		prevShadow = append([]shadow.DetectedAgent(nil), rec.ShadowAgents...)
		rec.Username = u.Username
		rec.Department = u.Department
		rec.Tier = tier
		rec.Version = hb.Version
		rec.ConfigHash = hb.ConfigHash
		rec.BinaryHash = hb.BinaryHash
		rec.Plugins = append([]string(nil), hb.Plugins...)
		if len(hb.PluginDetails) > 0 {
			rec.PluginDetails = append([]attest.PluginEvidence(nil), hb.PluginDetails...)
		} else {
			rec.PluginDetails = nil
		}
		rec.GuardApplied = hb.GuardApplied
		rec.OS = hb.OS
		rec.LastSeen = now
		rec.HeartbeatCount++
		// F43 slice 1: the latest shadow-AI scan replaces the
		// stored one (normalized: deduped + sorted). An agent
		// that was uninstalled stops being reported and drops
		// out; first sightings of unmanaged agents are collected
		// below for the discovery audit event. The record itself
		// is already in st.Terminals here, so a detection of the
		// enrolled agent type counts as managed by construction.
		rec.ShadowAgents = shadow.Normalize(hb.Shadow)
		if len(rec.ShadowAgents) == 0 {
			rec.ShadowAgents = nil
		}
		prevIDs := map[string]bool{}
		for _, d := range prevShadow {
			prevIDs[d.AgentID] = true
		}
		for _, d := range rec.ShadowAgents {
			if prevIDs[d.AgentID] || isManagedAgent(st, u.ID, d.AgentID) {
				continue
			}
			newShadow = append(newShadow, d)
		}
		// Drift is judged by the F14 appraisal policy for this
		// agent type (nil policy = no appraisal, no drift), plus
		// the F38 plugin appraisal — the same evaluation login
		// uses, so a terminal cannot pass at login and drift
		// silently afterwards (or vice versa).
		rec.DriftReasons = terminal.DriftReasons(hb.Report(), st.AttestationPolicies[agentType])
		// F40: the upgrade grace-period warning rides the same
		// appraisal — stored on the record (and returned below)
		// so the terminal list shows which agents are running
		// against the upgrade clock. It never drifts or alerts.
		rec.VersionWarnings = terminal.VersionWarnings(hb.Report(), st.AttestationPolicies[agentType])
		// F40 slice 2: config baseline appraisal, per key. A
		// failed assertion drifts whatever the disposition (the
		// F38 plugin rule: observe still shows red), and the
		// disposition in force is stored on the record so the
		// gateway/MCP cut bites live; a compliant heartbeat
		// clears it (auto-remediation). Unreported keys are
		// stored as unverified — never a drift reason, never a
		// downgrade — so old sidecars are flagged, not failed.
		failedKeys := terminal.ConfigFailedKeys(hb.Report(), st.AttestationPolicies[agentType])
		if len(failedKeys) > 0 && !containsString(rec.DriftReasons, attest.ReasonConfigAssertionFailed) {
			rec.DriftReasons = append(rec.DriftReasons, attest.ReasonConfigAssertionFailed)
		}
		rec.ConfigDrift = failedKeys
		if len(rec.ConfigDrift) == 0 {
			rec.ConfigDrift = nil
		}
		rec.ConfigUnverified = terminal.ConfigMissingKeys(hb.Report(), st.AttestationPolicies[agentType])
		if len(rec.ConfigUnverified) == 0 {
			rec.ConfigUnverified = nil
		}
		newConfigAction := ""
		if len(failedKeys) > 0 {
			// failedKeys is non-empty only when a policy exists
			// (ConfigFailedKeys returns nil for a nil policy).
			newConfigAction = attest.ConfigActionOrDefault(*st.AttestationPolicies[agentType])
		}
		configActionChanged = newConfigAction != prevConfigAction
		configDriftChanged = strings.Join(failedKeys, ",") != strings.Join(prevConfigDrift, ",")
		if configActionChanged {
			rec.ConfigAction = newConfigAction
		}
		// F45 slice 1: the terminal's configured model endpoint
		// must be on the egress allowlist. The server re-judges
		// the reported model_endpoint itself — that verdict is
		// authoritative and covers old sidecars that do not
		// self-report; the sidecar's own self-check is only used
		// when no model endpoint is reported. No evidence at all
		// (no endpoint, no self-report) means unverified, never
		// failed — the F40 rule. A disabled policy means the
		// feature is off and nothing drifts.
		egressHost := ""
		if egress.PolicyOrDefault(st.EgressPolicy).Enabled {
			if ep, ok := hb.Config["model_endpoint"]; ok {
				if h, allowed, judged := egress.EvaluateEndpoint(egressEffective(st), ep, tier); judged && !allowed {
					egressHost = h
				}
			} else if hb.Egress != nil && !hb.Egress.Allowed {
				egressHost = hb.Egress.Host
			}
		}
		rec.EgressDrift = egressHost
		if egressHost != "" && !containsString(rec.DriftReasons, egress.ReasonNotAllowlisted) {
			rec.DriftReasons = append(rec.DriftReasons, egress.ReasonNotAllowlisted)
		}
		// F45 slice 2: connection summaries. The server
		// re-judges every entry against its own effective list
		// — that verdict is authoritative and covers a stale
		// or tampered sidecar. Off-list hosts join the same
		// drift reason code as the model endpoint, so one code
		// means "endpoint not allowlisted" wherever the
		// evidence came from. A disabled policy clears both
		// fields (feature off, same as slice 1); no reported
		// connections means no evidence, never a drift.
		if egress.PolicyOrDefault(st.EgressPolicy).Enabled {
			judged, offList := egress.JudgeConnections(egressEffective(st),
				egress.NormalizeConnections(hb.EgressConnections), tier)
			rec.EgressConnections = judged
			if len(rec.EgressConnections) == 0 {
				rec.EgressConnections = nil
			}
			rec.EgressConnDrift = offList
			if len(rec.EgressConnDrift) == 0 {
				rec.EgressConnDrift = nil
			}
			for _, h := range offList {
				if !containsString(prevEgressConnDrift, h) {
					newConnHosts = append(newConnHosts, h)
				}
			}
			if len(offList) > 0 && !containsString(rec.DriftReasons, egress.ReasonNotAllowlisted) {
				rec.DriftReasons = append(rec.DriftReasons, egress.ReasonNotAllowlisted)
			}
		} else {
			rec.EgressConnections = nil
			rec.EgressConnDrift = nil
		}
		// F45 slice 3: the disposition in force. Either egress
		// signal drifting takes the policy's action (default
		// downgrade); a clean heartbeat clears it
		// (auto-remediation, same as the F38 plugin and F40
		// config dispositions). A disabled policy clears both
		// drift fields above, so the action clears with them;
		// an admin changing the policy action re-grades a still
		// drifting terminal on its next heartbeat.
		egressDrifted := rec.EgressDrift != "" || len(rec.EgressConnDrift) > 0
		newEgressAction := ""
		if egressDrifted {
			newEgressAction = egress.ActionOrDefault(egress.PolicyOrDefault(st.EgressPolicy))
		}
		egressActionChanged = newEgressAction != prevEgressAction
		egressDriftChanged = rec.EgressDrift != prevEgressDrift ||
			strings.Join(rec.EgressConnDrift, ",") != strings.Join(prevEgressConnDrift, ",")
		if egressActionChanged {
			rec.EgressAction = newEgressAction
		}
		// F38 slice 3: the terminal owner's approved plugin
		// exceptions are honoured here, so a waived plugin stops
		// drifting (and its disposition clears) until the
		// exception expires — at which point the next heartbeat
		// drifts again with no admin click anywhere.
		excepted := exception.ExceptedPlugins(st.Exceptions, u.ID, now)
		reasons, unknown, action := pluginpol.EvaluateReportWithExceptions(hb.Report(), st.PluginPolicies, excepted, u.Department, nil, now)
		if len(reasons) > 0 || len(unknown) > 0 {
			for _, r := range reasons {
				if !containsString(rec.DriftReasons, r) {
					rec.DriftReasons = append(rec.DriftReasons, r)
				}
			}
			pluginUnknown = unknown
		}
		// F38 slice 2: the disposition in force for this terminal.
		// Violations take the policy's disposition; unknown plugins
		// alone (denylist, flagged but allowed) sit at warn; a
		// clean report clears the disposition — remediation is
		// automatic, no admin click needed.
		newAction := ""
		switch {
		case len(reasons) > 0:
			newAction = action
		case len(unknown) > 0:
			newAction = pluginpol.ActionWarn
		}
		pluginActionChanged = newAction != prevPluginAction
		pluginReasonsChanged = strings.Join(reasons, ",") != strings.Join(prevPluginReasons, ",")
		if pluginActionChanged {
			rec.PluginAction = newAction
			if newAction != "" {
				rec.PluginReasons = append([]string(nil), reasons...)
				at := now
				rec.PluginActionAt = &at
			} else {
				rec.PluginReasons = nil
				rec.PluginActionAt = nil
			}
		} else if newAction != "" {
			// Same disposition, new reasons: keep the record
			// current so the asset view never shows stale causes.
			rec.PluginReasons = append([]string(nil), reasons...)
		}
		rec.PluginUnknown = append([]string(nil), unknown...)
		if len(rec.PluginUnknown) == 0 {
			rec.PluginUnknown = nil
		}
		pluginUnknownChanged = strings.Join(unknown, ",") != strings.Join(prevPluginUnknown, ",")
		if hb.Offline != nil && hb.Offline.Events > 0 {
			off := *hb.Offline
			rec.LastOfflineAudit = &off
			rec.LastOfflineAt = &now
		}
	})
	_ = a.st.Save()
	// F43 slice 1: first sighting of an unmanaged agent on this
	// machine is audited (the discovery signal); the heartbeat
	// itself is not audited, and re-reports of a known detection
	// are not re-audited. Managed detections (the enrolled agent
	// itself, or an agent with an enrolled record for this user)
	// are routine and stay out of the audit log.
	for _, d := range newShadow {
		det := map[string]string{"agent_type": agentType, "shadow_agent": d.AgentID,
			"agent_name": d.Name, "evidence": d.Evidence}
		if d.Version != "" {
			det["version"] = d.Version
		}
		a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, AgentType: agentType,
			Kind: "terminal", Action: "shadow_agent_detected", Decision: "allow", Detail: det})
	}
	// Audit only transitions and backfills, never the heartbeat
	// itself: a heartbeat per minute per terminal would drown the
	// log, and the record already carries the latest state.
	detail := map[string]string{"agent_type": agentType, "version": hb.Version, "tier": tier}
	if isNew {
		a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, AgentType: agentType,
			Kind: "terminal", Action: "terminal_registered", Decision: "allow", Detail: detail})
	}
	driftNow := len(rec.DriftReasons) > 0
	driftWas := len(prevDrift) > 0
	if driftNow && !driftWas {
		d := map[string]string{"agent_type": agentType, "version": hb.Version,
			"reasons": strings.Join(rec.DriftReasons, ",")}
		// Denylist unknown plugins are allowed by default but
		// flagged: record them so the alert (slice 2) has the
		// names without waiting for the next drift transition.
		if len(pluginUnknown) > 0 {
			d["plugin_unknown"] = strings.Join(pluginUnknown, ",")
		}
		// F40 slice 2: the failed baseline keys (names only,
		// never the reported values) so the alert carries which
		// config items are off, not just the category code.
		if len(rec.ConfigDrift) > 0 {
			d["config_keys"] = strings.Join(rec.ConfigDrift, ",")
		}
		// F45 slice 1: the off-list endpoint host, so the drift
		// alert names the endpoint instead of only the code.
		if rec.EgressDrift != "" {
			d["egress_endpoint"] = rec.EgressDrift
		}
		// F45 slice 2: the off-list connection hosts, so the
		// drift alert names them too.
		if len(rec.EgressConnDrift) > 0 {
			d["egress_connections"] = strings.Join(rec.EgressConnDrift, ",")
		}
		a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, AgentType: agentType,
			Kind: "terminal", Action: "terminal_drift", Decision: "allow", Detail: d})
	} else if !driftNow && driftWas {
		a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, AgentType: agentType,
			Kind: "terminal", Action: "terminal_drift_cleared", Decision: "allow", Detail: detail})
	}
	// F45 slice 1+2: egress drift transitions get their own
	// alertable event when terminal_drift above did not already
	// cover them — a terminal already drifted for other reasons
	// would otherwise pick up an egress violation silently (the
	// same gap the plugin-unknown event closes). The transition
	// covers both signals: a newly off-list model endpoint and
	// newly seen off-list connections, in one event per
	// heartbeat. Remediation is always recorded, so the fix
	// stays visible while other drift remains.
	egressAppeared := (rec.EgressDrift != "" && prevEgressDrift == "") || len(newConnHosts) > 0
	egressCleared := rec.EgressDrift == "" && len(rec.EgressConnDrift) == 0 &&
		(prevEgressDrift != "" || len(prevEgressConnDrift) > 0)
	if egressAppeared && !(driftNow && !driftWas) {
		d := map[string]string{"agent_type": agentType, "version": hb.Version}
		if rec.EgressDrift != "" && prevEgressDrift == "" {
			d["endpoint"] = rec.EgressDrift
		}
		if len(newConnHosts) > 0 {
			d["connections"] = strings.Join(newConnHosts, ",")
		}
		a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, AgentType: agentType,
			Kind: "terminal", Action: "terminal_egress_drift", Decision: "allow", Detail: d})
	} else if egressCleared {
		d := map[string]string{"agent_type": agentType, "version": hb.Version}
		if prevEgressDrift != "" {
			d["previous_endpoint"] = prevEgressDrift
		}
		if len(prevEgressConnDrift) > 0 {
			d["previous_connections"] = strings.Join(prevEgressConnDrift, ",")
		}
		// F45 slice 3: a disposition in force at clear time is
		// named here, so the remediation event also closes the
		// action (no second remediation event, unlike the
		// plugin/config pattern — drift and action clear together).
		if prevEgressAction != "" {
			d["previous_action"] = prevEgressAction
		}
		a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, AgentType: agentType,
			Kind: "terminal", Action: "terminal_egress_remediated", Decision: "allow", Detail: d})
	}
	// F45 slice 3: egress disposition transitions are audited on
	// their own, mirroring the plugin/config dispositions — drift
	// alone does not say which rung of the ladder is in force, and
	// a terminal already drifted for other reasons would otherwise
	// escalate silently. The action event is not alerted (the
	// drift alert covers first entry); remediation rides the
	// terminal_egress_remediated event above.
	if rec.EgressAction != "" && (egressActionChanged || egressDriftChanged) {
		d := map[string]string{"agent_type": agentType, "version": hb.Version,
			"action": rec.EgressAction}
		if rec.EgressDrift != "" {
			d["endpoint"] = rec.EgressDrift
		}
		if len(rec.EgressConnDrift) > 0 {
			d["connections"] = strings.Join(rec.EgressConnDrift, ",")
		}
		a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, AgentType: agentType,
			Kind: "terminal", Action: "terminal_egress_action", Decision: "allow", Detail: d})
	}
	// F38 slice 2: plugin disposition transitions are audited on
	// their own — drift alone does not say which rung of the ladder
	// is in force, and a terminal already drifted for F14 reasons
	// would otherwise escalate silently. The action event is not
	// alerted (the drift alert covers first entry); remediation is
	// recorded so the auto-restore is visible in the audit trail.
	if rec.PluginAction != "" && (pluginActionChanged || pluginReasonsChanged) {
		d := map[string]string{"agent_type": agentType, "version": hb.Version,
			"action": rec.PluginAction, "reasons": strings.Join(rec.PluginReasons, ",")}
		a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, AgentType: agentType,
			Kind: "terminal", Action: "terminal_plugin_action", Decision: "allow", Detail: d})
	} else if rec.PluginAction == "" && prevPluginAction != "" {
		d := map[string]string{"agent_type": agentType, "version": hb.Version,
			"previous_action": prevPluginAction}
		a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, AgentType: agentType,
			Kind: "terminal", Action: "terminal_plugin_remediated", Decision: "allow", Detail: d})
	}
	// F40 slice 2: config disposition transitions are audited on
	// their own, mirroring the plugin disposition above — drift
	// alone does not say which rung of the ladder is in force, and
	// a terminal already drifted for other reasons would otherwise
	// escalate silently. Remediation is recorded so the automatic
	// lift is visible in the audit trail.
	if rec.ConfigAction != "" && (configActionChanged || configDriftChanged) {
		d := map[string]string{"agent_type": agentType, "version": hb.Version,
			"action": rec.ConfigAction, "keys": strings.Join(rec.ConfigDrift, ",")}
		a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, AgentType: agentType,
			Kind: "terminal", Action: "terminal_config_action", Decision: "allow", Detail: d})
	} else if rec.ConfigAction == "" && prevConfigAction != "" {
		d := map[string]string{"agent_type": agentType, "version": hb.Version,
			"previous_action": prevConfigAction}
		a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, AgentType: agentType,
			Kind: "terminal", Action: "terminal_config_remediated", Decision: "allow", Detail: d})
	}
	// Unknown plugins alone do not drift, so they get their own
	// alertable event — unless this heartbeat already fired a
	// terminal_drift event, which carries the same names in its
	// detail and already alerted.
	if pluginUnknownChanged && len(pluginUnknown) > 0 && !(driftNow && !driftWas) {
		d := map[string]string{"agent_type": agentType, "version": hb.Version,
			"plugins": strings.Join(pluginUnknown, ",")}
		a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, AgentType: agentType,
			Kind: "terminal", Action: "terminal_plugin_unknown", Decision: "allow", Detail: d})
	}
	if hb.Offline != nil && hb.Offline.Events > 0 {
		byCat := make([]string, 0, len(hb.Offline.ByCategory))
		for k, v := range hb.Offline.ByCategory {
			byCat = append(byCat, k+":"+strconv.FormatInt(v, 10))
		}
		sort.Strings(byCat)
		d := map[string]string{"agent_type": agentType,
			"events":       strconv.Itoa(hb.Offline.Events),
			"blocked":      strconv.Itoa(hb.Offline.Blocked),
			"unreachable":  strconv.Itoa(hb.Offline.Unreachable),
			"window_start": hb.Offline.WindowStart.Format(time.RFC3339),
			"window_end":   hb.Offline.WindowEnd.Format(time.RFC3339),
			"by_category":  strings.Join(byCat, ",")}
		a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, AgentType: agentType,
			Kind: "terminal", Action: "terminal_offline_audit", Decision: "allow", Detail: d})
	}
	// F42: managed file-read decisions ride the heartbeat. Each
	// read is one audit event — directory, level and decision only,
	// never the file name or content. Denials are alertable (see
	// alert.FromEvent); allows and summaries are routine audit.
	for _, e := range hb.DirReads {
		d := map[string]string{"agent_type": agentType, "dir": e.Dir,
			"level": e.Level, "decision": e.Decision,
			"registered": strconv.FormatBool(e.Registered)}
		if e.Decision == "deny" {
			a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, AgentType: agentType,
				Kind: "terminal", Action: "terminal_dir_read_denied", Decision: "block", Detail: d})
		} else {
			a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, AgentType: agentType,
				Kind: "terminal", Action: "terminal_dir_read", Decision: "allow", Detail: d})
		}
	}
	drift := rec.DriftReasons
	if drift == nil {
		drift = []string{}
	}
	warnings := rec.VersionWarnings
	if warnings == nil {
		warnings = []string{}
	}
	if pluginUnknown == nil {
		pluginUnknown = []string{}
	}
	configDrift := rec.ConfigDrift
	if configDrift == nil {
		configDrift = []string{}
	}
	configUnverified := rec.ConfigUnverified
	if configUnverified == nil {
		configUnverified = []string{}
	}
	egressConnDrift := rec.EgressConnDrift
	if egressConnDrift == nil {
		egressConnDrift = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"terminal_id": rec.ID, "status": rec.Status(now), "drift_reasons": drift,
		"version_warnings": warnings,
		"plugin_unknown":   pluginUnknown, "plugin_action": rec.PluginAction,
		"config_drift": configDrift, "config_unverified": configUnverified,
		"config_action": rec.ConfigAction,
		// The off-list endpoint host (backlog F45 slice 1): the
		// reason code alone does not say which host drifted.
		"egress_drift": rec.EgressDrift,
		// The off-list connection hosts (backlog F45 slice 2).
		"egress_conn_drift": egressConnDrift,
		// The disposition in force, if any (backlog F45 slice 3).
		"egress_action": rec.EgressAction,
		"last_seen":     rec.LastSeen,
		// The sidecar learns its server-authoritative tier here
		// (backlog F42): a downgraded token tightens directory
		// decisions on the endpoint without any config change.
		"tier": tier,
	})
}

// containsString reports whether list holds s.
func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// terminalView is the admin-facing terminal row: the record plus its
// computed freshness status.
type terminalView struct {
	*terminal.Terminal
	Status string `json:"status"`
}

// GET /api/terminals — the admin asset list (backlog F23). Filters:
// department, agent_type, version, status (online|stale|offline),
// drift (true = only drifted terminals). Sorted by last seen,
// newest first.
func (a *API) listTerminals(w http.ResponseWriter, r *http.Request, u *store.User) {
	q := r.URL.Query()
	dept := q.Get("department")
	agent := q.Get("agent_type")
	version := q.Get("version")
	status := q.Get("status")
	if status != "" && status != terminal.StatusOnline && status != terminal.StatusStale && status != terminal.StatusOffline {
		writeErr(w, http.StatusBadRequest, "invalid status (online|stale|offline)")
		return
	}
	driftFilter := -1 // -1 unset, 0 only clean, 1 only drifted
	if v := q.Get("drift"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid drift (true|false)")
			return
		}
		if b {
			driftFilter = 1
		} else {
			driftFilter = 0
		}
	}
	now := time.Now()
	var out []terminalView
	a.st.Read(func(st *store.State) {
		for _, t := range st.Terminals {
			if dept != "" && t.Department != dept {
				continue
			}
			if agent != "" && t.AgentType != agent {
				continue
			}
			if version != "" && t.Version != version {
				continue
			}
			if status != "" && t.Status(now) != status {
				continue
			}
			if driftFilter == 1 && !t.IsDrifted() {
				continue
			}
			if driftFilter == 0 && t.IsDrifted() {
				continue
			}
			out = append(out, terminalView{Terminal: t, Status: t.Status(now)})
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	if out == nil {
		out = []terminalView{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"terminals": out})
}

// GET /api/terminals/{id} — one terminal's record.
func (a *API) getTerminal(w http.ResponseWriter, r *http.Request, u *store.User) {
	var rec *terminal.Terminal
	a.st.Read(func(st *store.State) { rec = st.Terminals[r.PathValue("id")] })
	if rec == nil {
		writeErr(w, http.StatusNotFound, "terminal not found")
		return
	}
	writeJSON(w, http.StatusOK, terminalView{Terminal: rec, Status: rec.Status(time.Now())})
}

// GET /api/sidecar/policy — the policy snapshot a sidecar caches
// (backlog F23). Any valid token may fetch it: the snapshot holds
// word lists and a dry-run flag, not secrets, and the sidecar
// enforces it locally. The version lets the sidecar tell a stale
// cache from a current one.
func (a *API) getSidecarPolicy(w http.ResponseWriter, r *http.Request, u *store.User) {
	if a.sidecarPolicyFn == nil {
		writeErr(w, http.StatusServiceUnavailable, "sidecar policy unavailable")
		return
	}
	snap := a.sidecarPolicyFn()
	dirs := snap.Directories
	if dirs == nil {
		dirs = []terminal.DirMapping{}
	}
	eg := snap.Egress
	if eg == nil {
		eg = []egress.Entry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"source":            "gateway",
		"version":           snap.Version,
		"banned_words":      snap.BannedWords,
		"custom_words":      snap.CustomWords,
		"dry_run":           snap.DryRun,
		"offline_max_level": snap.OfflineMaxLevel,
		// The folder -> level table (backlog F42): the same
		// registry F18 indexes, so directory access and the
		// knowledge base can never disagree about a folder.
		"directories": dirs,
		// The effective egress allowlist (backlog F45 slice 1):
		// manual entries plus channel-derived hosts, each
		// labelled with its source. The enabled flag must travel
		// with the list: without it the sidecar decodes false and
		// the version hash no longer matches, so Verify fails and
		// the refresh is silently dropped.
		"egress":         eg,
		"egress_enabled": snap.EgressEnabled,
	})
}
