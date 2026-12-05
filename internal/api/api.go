// Package api implements the management/employee REST API (/api/...),
// separate from the agent-facing token体系 on /v1 and /mcp.
package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/myjnathan/agentgate/internal/alert"
	"github.com/myjnathan/agentgate/internal/audit"
	"github.com/myjnathan/agentgate/internal/auth"
	"github.com/myjnathan/agentgate/internal/autorouter"
	"github.com/myjnathan/agentgate/internal/backup"
	"github.com/myjnathan/agentgate/internal/cache"
	"github.com/myjnathan/agentgate/internal/distrib"
	"github.com/myjnathan/agentgate/internal/federation"
	"github.com/myjnathan/agentgate/internal/folderkb"
	"github.com/myjnathan/agentgate/internal/inject"
	"github.com/myjnathan/agentgate/internal/keylife"
	"github.com/myjnathan/agentgate/internal/oidc"
	"github.com/myjnathan/agentgate/internal/orgsync"
	"github.com/myjnathan/agentgate/internal/otel"
	"github.com/myjnathan/agentgate/internal/restadapter"
	"github.com/myjnathan/agentgate/internal/roles"
	"github.com/myjnathan/agentgate/internal/secretbox"
	"github.com/myjnathan/agentgate/internal/semidx"
	"github.com/myjnathan/agentgate/internal/semreview"
	"github.com/myjnathan/agentgate/internal/store"
	"github.com/myjnathan/agentgate/internal/terminal"
	"github.com/myjnathan/agentgate/internal/toolrisk"
)

type API struct {
	st         *store.Store
	auth       *auth.Service
	box        *secretbox.Box
	audit      *audit.Log
	dispatcher *alert.Dispatcher
	fed        *federation.Registry
	restAd     *restadapter.Adapter
	oidc       *oidc.Provider
	fk         *folderkb.Registry
	semidx     *semidx.Index
	semModel   *semidx.ModelGenerator
	pkgs       *distrib.Registry
	orgsync    *orgsync.Syncer
	cache      *cache.Cache
	tracer     *otel.Tracer
	// sidecarPolicy returns the policy snapshot a sidecar caches
	// (backlog F23); nil when the server was started without one.
	sidecarPolicyFn func() terminal.PolicySnapshot
	// semReviewStats returns the gateway's semantic-review runtime
	// counters (backlog F28); nil when the server was started
	// without a gateway wired in.
	semReviewStats func() semreview.Stats
	// injectionStats returns the gateway's prompt-injection
	// runtime counters (backlog F39); nil when the server was
	// started without a gateway wired in.
	injectionStats func() inject.Stats
	// autoRouteStats returns the gateway's smart-routing runtime
	// counters (backlog F30); nil when the server was started
	// without a gateway wired in.
	autoRouteStats func() autorouter.Stats
	// allowTopSecretExceptions is the operator opt-in for
	// top-secret exceptions (backlog F24); default false.
	allowTopSecretExceptions bool
	// backupSvc is the object-storage backup service (backlog F27
	// phase 3 B1), wired by cmd/agentgate; nil when the API runs
	// without one (tests), in which case status reports unconfigured
	// and runs answer 503.
	backupSvc *backup.Service
	// confirms is the pending high-risk tool-call confirmation
	// store (backlog F41), shared with the MCP server and wired by
	// cmd/agentgate; nil when the API runs without one (tests), in
	// which case the queue endpoints answer 503.
	confirms *toolrisk.Confirmations
	// keylifeMu serialises expiry-reminder sweeps (backlog F44): the
	// hourly ticker and the manual check endpoint must not overlap,
	// or the same reminder level could be alerted twice.
	keylifeMu sync.Mutex
	// setupCodeHash is the SHA-256 hash of the one-time first-admin
	// setup code (backlog F34); nil when no code is live. setupMu
	// guards it and the failed-attempt counter.
	setupMu       sync.Mutex
	setupCodeHash []byte
	setupAttempts int
	// launchPhaseApplier / redactForTierApplier / wordsApplier /
	// wordsReader are the gateway's runtime setters (backlog F34),
	// wired by cmd/agentgate; nil when the API runs without a
	// gateway (tests), in which case changes are persisted only.
	launchPhaseApplier   func(string)
	redactForTierApplier func(map[store.Tier]bool)
	wordsApplier         func(banned, custom []string)
	wordsReader          func() (banned, custom []string)
}

func New(st *store.Store, au *auth.Service, box *secretbox.Box, al *audit.Log) *API {
	return &API{st: st, auth: au, box: box, audit: al}
}

// SetTracer wires the OpenTelemetry exporter (backlog F16) used by
// the /api/otel status and test endpoints.
func (a *API) SetTracer(tr *otel.Tracer) {
	a.tracer = tr
}

// SetAlertDispatcher wires the alert dispatcher (backlog F5) used by
// the webhook test endpoint and the list status columns.
func (a *API) SetAlertDispatcher(d *alert.Dispatcher) {
	a.dispatcher = d
}

// SetBackupService wires the object-storage backup service (backlog
// F27 phase 3 B1) used by the /api/backup status, config and run
// endpoints.
func (a *API) SetBackupService(svc *backup.Service) {
	a.backupSvc = svc
}

func (a *API) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/login", a.login)
	mux.HandleFunc("GET /api/auth/providers", a.oidcProviders)
	mux.HandleFunc("GET /api/auth/oidc/status", a.requireAdmin(a.oidcStatus))
	mux.HandleFunc("GET /auth/oidc/login", a.oidcLogin)
	mux.HandleFunc("GET /auth/oidc/callback", a.oidcCallback)
	mux.HandleFunc("GET /api/me", a.requireSession(a.me))
	mux.HandleFunc("GET /api/users", a.requirePerm(roles.UsersRead, a.listUsers))
	mux.HandleFunc("GET /api/users/roles", a.requirePerm(roles.UsersRead, a.listRoles))
	mux.HandleFunc("PATCH /api/users/{id}", a.requirePerm(roles.UsersWrite, a.updateUser))
	mux.HandleFunc("POST /api/device/approve", a.requireSession(a.deviceApprove))
	// Channels and tokens are operator territory (F26): the
	// operations administrator runs them, the auditor may not.
	mux.HandleFunc("GET /api/channels", a.requirePerm(roles.Channels, a.listChannels))
	mux.HandleFunc("GET /api/channels/presets", a.requirePerm(roles.Channels, a.listChannelPresets))
	mux.HandleFunc("POST /api/channels", a.requirePerm(roles.Channels, a.createChannel))
	mux.HandleFunc("POST /api/channels/{id}/keys", a.requirePerm(roles.Channels, a.addChannelKey))
	mux.HandleFunc("DELETE /api/channels/{id}/keys/{index}", a.requirePerm(roles.Channels, a.deleteChannelKey))
	mux.HandleFunc("POST /api/channels/{id}/keys/{index}/enable", a.requirePerm(roles.Channels, a.enableChannelKey))
	mux.HandleFunc("POST /api/channels/{id}/keys/{index}/disable", a.requirePerm(roles.Channels, a.disableChannelKey))
	mux.HandleFunc("POST /api/channels/{id}/keys/{index}/expires", a.requirePerm(roles.Channels, a.setChannelKeyExpires))
	// F44: run the channel-key expiry reminder sweep on demand.
	mux.HandleFunc("POST /api/keylife/check", a.requirePerm(roles.Channels, a.checkKeyLife))
	mux.HandleFunc("GET /api/skills", a.requireSession(a.listSkills))
	mux.HandleFunc("POST /api/skills", a.requireSession(a.createSkill))
	mux.HandleFunc("POST /api/skills/{id}/review", a.requireAdmin(a.reviewSkill))
	mux.HandleFunc("GET /api/skills/{id}/download", a.requireTokenOrSession(a.downloadSkill))
	// Audit is read-only for the auditor (F26); archiving (moving
	// events out of the hot log) stays admin/security.
	mux.HandleFunc("GET /api/audit", a.requirePerm(roles.AuditRead, a.queryAudit))
	mux.HandleFunc("GET /api/audit/verify", a.requirePerm(roles.AuditRead, a.verifyAudit))
	mux.HandleFunc("GET /api/audit/export", a.requirePerm(roles.AuditExport, a.exportAudit))
	mux.HandleFunc("POST /api/audit/archive", a.requireAdmin(a.archiveAudit))
	// Object-storage backup (backlog F27 phase 3 B1): status,
	// console configuration and manual runs are operator territory.
	mux.HandleFunc("GET /api/backup/status", a.requireAdmin(a.backupStatus))
	mux.HandleFunc("POST /api/backup/config", a.requireAdmin(a.setBackupConfig))
	mux.HandleFunc("POST /api/backup/run", a.requireAdmin(a.runBackup))
	mux.HandleFunc("GET /api/stats", a.requirePerm(roles.AuditRead, a.getStats))
	mux.HandleFunc("GET /api/sidecar/stats", a.requirePerm(roles.AuditRead, a.sidecarStats))
	mux.HandleFunc("GET /api/otel", a.requirePerm(roles.OTel, a.otelStatus))
	mux.HandleFunc("POST /api/otel/test", a.requirePerm(roles.OTel, a.otelTest))
	mux.HandleFunc("GET /api/budgets", a.requireAdmin(a.listBudgets))
	mux.HandleFunc("POST /api/budgets", a.requireAdmin(a.createBudget))
	mux.HandleFunc("PATCH /api/budgets/{id}", a.requireAdmin(a.updateBudget))
	mux.HandleFunc("DELETE /api/budgets/{id}", a.requireAdmin(a.deleteBudget))
	mux.HandleFunc("GET /api/cache", a.requirePerm(roles.Cache, a.getCache))
	mux.HandleFunc("POST /api/cache", a.requirePerm(roles.Cache, a.setCache))
	mux.HandleFunc("POST /api/cache/clear", a.requirePerm(roles.Cache, a.clearCache))
	mux.HandleFunc("GET /api/tokens", a.requirePerm(roles.Tokens, a.listTokens))
	mux.HandleFunc("PATCH /api/tokens/{id}", a.requirePerm(roles.Tokens, a.updateTokenLimits))
	mux.HandleFunc("GET /api/alerts/webhooks", a.requireAdmin(a.listWebhooks))
	mux.HandleFunc("POST /api/alerts/webhooks", a.requireAdmin(a.createWebhook))
	mux.HandleFunc("DELETE /api/alerts/webhooks/{id}", a.requireAdmin(a.deleteWebhook))
	mux.HandleFunc("POST /api/alerts/webhooks/{id}/test", a.requireAdmin(a.testWebhook))
	mux.HandleFunc("GET /api/mcp/upstreams", a.requireAdmin(a.listUpstreams))
	mux.HandleFunc("POST /api/mcp/upstreams", a.requireAdmin(a.createUpstream))
	mux.HandleFunc("DELETE /api/mcp/upstreams/{id}", a.requireAdmin(a.deleteUpstream))
	mux.HandleFunc("POST /api/mcp/upstreams/{id}/test", a.requireAdmin(a.testUpstream))
	mux.HandleFunc("GET /api/mcp/rest-tools", a.requireAdmin(a.listRESTTools))
	mux.HandleFunc("POST /api/mcp/rest-tools", a.requireAdmin(a.createRESTTool))
	mux.HandleFunc("DELETE /api/mcp/rest-tools/{id}", a.requireAdmin(a.deleteRESTTool))
	mux.HandleFunc("POST /api/mcp/rest-tools/{id}/test", a.requireAdmin(a.testRESTTool))
	mux.HandleFunc("GET /api/prompts", a.requireSession(a.listPrompts))
	mux.HandleFunc("POST /api/prompts", a.requireSession(a.createPrompt))
	mux.HandleFunc("GET /api/prompts/{id}", a.requireSession(a.getPrompt))
	mux.HandleFunc("POST /api/prompts/{id}/versions", a.requireSession(a.addPromptVersion))
	mux.HandleFunc("POST /api/prompts/{id}/review", a.requireAdmin(a.reviewPrompt))
	mux.HandleFunc("POST /api/prompts/{id}/publish", a.requireAdmin(a.publishPrompt))
	mux.HandleFunc("DELETE /api/prompts/{id}", a.requireAdmin(a.deletePrompt))
	mux.HandleFunc("GET /api/kb/folders", a.requireAdmin(a.listFolderSources))
	mux.HandleFunc("POST /api/kb/folders", a.requireAdmin(a.createFolderSource))
	mux.HandleFunc("DELETE /api/kb/folders/{id}", a.requireAdmin(a.deleteFolderSource))
	mux.HandleFunc("POST /api/kb/folders/{id}/rescan", a.requireAdmin(a.rescanFolderSource))
	mux.HandleFunc("GET /api/kb/semantic/coverage", a.requireAdmin(a.semanticCoverage))
	mux.HandleFunc("GET /api/kb/semantic/entries", a.requireAdmin(a.semanticEntries))
	mux.HandleFunc("POST /api/kb/folders/{id}/semantic", a.requireAdmin(a.regenerateSemantic))
	mux.HandleFunc("GET /api/kb/packages", a.requireSession(a.listKnowledgePackages))
	mux.HandleFunc("POST /api/kb/packages", a.requireSession(a.createKnowledgePackage))
	mux.HandleFunc("GET /api/kb/packages/{id}", a.requireSession(a.getKnowledgePackage))
	mux.HandleFunc("POST /api/kb/packages/{id}/versions", a.requireSession(a.addKnowledgePackageVersion))
	mux.HandleFunc("POST /api/kb/packages/{id}/review", a.requireAdmin(a.reviewKnowledgePackage))
	mux.HandleFunc("POST /api/kb/packages/{id}/publish", a.requireAdmin(a.publishKnowledgePackage))
	mux.HandleFunc("DELETE /api/kb/packages/{id}", a.requireAdmin(a.deleteKnowledgePackage))
	mux.HandleFunc("POST /api/setup/device/start", a.deviceStart)
	mux.HandleFunc("POST /api/setup/device/poll", a.devicePoll)
	mux.HandleFunc("POST /api/setup/device/attest", a.deviceAttest)
	// First-run onboarding (backlog F34): the setup code flow is
	// unauthenticated by design (no admin exists yet); the
	// onboarding endpoints are admin/security policy.
	mux.HandleFunc("GET /api/setup/status", a.setupStatus)
	mux.HandleFunc("POST /api/setup", a.setupFirstAdmin)
	mux.HandleFunc("GET /api/onboarding/templates", a.requirePerm(roles.Policy, a.listTemplates))
	mux.HandleFunc("POST /api/onboarding/apply-template", a.requirePerm(roles.Policy, a.applyTemplate))
	mux.HandleFunc("GET /api/onboarding/launch-phase", a.requirePerm(roles.Policy, a.getLaunchPhase))
	mux.HandleFunc("POST /api/onboarding/launch-phase", a.requirePerm(roles.Policy, a.setLaunchPhase))
	mux.HandleFunc("GET /api/onboarding/checklist", a.requirePerm(roles.AuditRead, a.getChecklist))
	// DLP word lists (backlog F35 P1): the console page that
	// replaces env vars + restart for banned/custom words.
	mux.HandleFunc("GET /api/dlp/words", a.requirePerm(roles.Policy, a.listDLPWords))
	mux.HandleFunc("POST /api/dlp/words", a.requirePerm(roles.Policy, a.updateDLPWords))
	mux.HandleFunc("POST /api/onboarding/ack", a.requireAdmin(a.ackOnboarding))
	mux.HandleFunc("POST /api/onboarding/complete", a.requireAdmin(a.completeOnboarding))
	mux.HandleFunc("GET /api/attestation/policies", a.requireAdmin(a.listAttestationPolicies))
	mux.HandleFunc("POST /api/attestation/policies", a.requireAdmin(a.upsertAttestationPolicy))
	mux.HandleFunc("DELETE /api/attestation/policies/{agent}", a.requireAdmin(a.deleteAttestationPolicy))
	mux.HandleFunc("GET /api/attestation/reports", a.requirePerm(roles.AuditRead, a.listAttestationReports))
	// Plugin policies (backlog F38, slice 1) and the plugin asset
	// view (slice 2).
	mux.HandleFunc("GET /api/plugin/assets", a.requireAdmin(a.listPluginAssets))
	mux.HandleFunc("POST /api/plugin/check", a.requireTokenOrSession(a.checkPlugin))
	mux.HandleFunc("GET /api/plugin/policies", a.requireAdmin(a.listPluginPolicies))
	mux.HandleFunc("POST /api/plugin/policies", a.requireAdmin(a.createPluginPolicy))
	mux.HandleFunc("GET /api/plugin/policies/{id}", a.requireAdmin(a.getPluginPolicy))
	mux.HandleFunc("PUT /api/plugin/policies/{id}", a.requireAdmin(a.updatePluginPolicy))
	mux.HandleFunc("DELETE /api/plugin/policies/{id}", a.requireAdmin(a.deletePluginPolicy))
	// Terminal egress allowlist (backlog F45, slice 1).
	mux.HandleFunc("GET /api/egress", a.requireAdmin(a.getEgress))
	mux.HandleFunc("PUT /api/egress", a.requireAdmin(a.putEgress))
	mux.HandleFunc("GET /api/packages", a.requireAdmin(a.listPackages))
	mux.HandleFunc("POST /api/packages", a.requireAdmin(a.uploadPackage))
	mux.HandleFunc("POST /api/packages/uploads", a.requireAdmin(a.initUpload))
	mux.HandleFunc("GET /api/packages/uploads/{id}/status", a.requireAdmin(a.uploadStatus))
	mux.HandleFunc("PUT /api/packages/uploads/{id}", a.requireAdmin(a.uploadChunk))
	mux.HandleFunc("POST /api/packages/uploads/{id}/complete", a.requireAdmin(a.completeUpload))
	mux.HandleFunc("DELETE /api/packages/uploads/{id}", a.requireAdmin(a.abortUpload))
	mux.HandleFunc("GET /api/packages/{id}/download", a.requireSession(a.downloadPackage))
	mux.HandleFunc("DELETE /api/packages/{id}", a.requireAdmin(a.deletePackage))
	mux.HandleFunc("POST /api/packages/{id}/baseline", a.requireAdmin(a.registerBaseline))
	mux.HandleFunc("POST /api/packages/cleanup", a.requireAdmin(a.cleanupPackages))
	mux.HandleFunc("POST /api/packages/user-bundle", a.requireAdmin(a.generateUserBundle))
	mux.HandleFunc("GET /api/orgsync/providers", a.requireAdmin(a.listOrgProviders))
	mux.HandleFunc("POST /api/orgsync/providers", a.requireAdmin(a.createOrgProvider))
	mux.HandleFunc("GET /api/orgsync/providers/{id}", a.requireAdmin(a.getOrgProvider))
	mux.HandleFunc("DELETE /api/orgsync/providers/{id}", a.requireAdmin(a.deleteOrgProvider))
	mux.HandleFunc("POST /api/orgsync/providers/{id}/sync", a.requireAdmin(a.syncOrgProvider))
	mux.HandleFunc("POST /api/orgsync/providers/{id}/test", a.requireAdmin(a.testOrgProvider))
	mux.HandleFunc("POST /api/orgsync/bindings", a.requireAdmin(a.bindOrgIdentity))
	mux.HandleFunc("DELETE /api/orgsync/bindings/{user_id}/{provider}", a.requireAdmin(a.unbindOrgIdentity))
	mux.HandleFunc("GET /api/orgsync/bindings", a.requireSession(a.listMyOrgBindings))
	mux.HandleFunc("POST /api/terminals/heartbeat", a.requireTokenOrSession(a.terminalHeartbeat))
	mux.HandleFunc("GET /api/terminals", a.requireAdmin(a.listTerminals))
	mux.HandleFunc("GET /api/terminals/{id}", a.requireAdmin(a.getTerminal))
	mux.HandleFunc("GET /api/shadow-agents", a.requireAdmin(a.listShadowAgents))
	mux.HandleFunc("POST /api/shadow-agents/dismiss", a.requireAdmin(a.dismissShadowAgent))
	mux.HandleFunc("POST /api/shadow-agents/restore", a.requireAdmin(a.restoreShadowAgent))
	mux.HandleFunc("GET /api/sidecar/policy", a.requireTokenOrSession(a.getSidecarPolicy))
	mux.HandleFunc("POST /api/exceptions", a.requireSession(a.createException))
	mux.HandleFunc("GET /api/exceptions", a.requireSession(a.listExceptions))
	mux.HandleFunc("GET /api/exceptions/{id}", a.requireSession(a.getException))
	mux.HandleFunc("POST /api/exceptions/{id}/approve", a.requireAdmin(a.approveException))
	mux.HandleFunc("POST /api/exceptions/{id}/reject", a.requireAdmin(a.rejectException))
	mux.HandleFunc("POST /api/exceptions/{id}/revoke", a.requireAdmin(a.revokeException))
	// Tool-risk confirmations (backlog F41): the admin queue for
	// suspended high-risk calls; the management-UI page lands in
	// slice 2. The /mine endpoints are the employee channel: the
	// caller decides only their own token's (or their own actor's)
	// pending records, via the agent token or a web session.
	mux.HandleFunc("GET /api/tool-confirmations", a.requireAdmin(a.listConfirmations))
	mux.HandleFunc("POST /api/tool-confirmations/{id}/approve", a.requireAdmin(a.approveConfirmation))
	mux.HandleFunc("POST /api/tool-confirmations/{id}/deny", a.requireAdmin(a.denyConfirmation))
	mux.HandleFunc("GET /api/tool-confirmations/mine", a.requireTokenOrSession(a.listMineConfirmations))
	mux.HandleFunc("POST /api/tool-confirmations/mine/{id}/approve", a.requireTokenOrSession(a.decideMineConfirmation("approve")))
	mux.HandleFunc("POST /api/tool-confirmations/mine/{id}/deny", a.requireTokenOrSession(a.decideMineConfirmation("deny")))
	// Reports are the auditor's working surface (F26): generating and
	// exporting is read-side work; deleting a frozen report stays
	// admin/security.
	mux.HandleFunc("GET /api/reports", a.requirePerm(roles.ReportsWrite, a.listReports))
	mux.HandleFunc("POST /api/reports", a.requirePerm(roles.ReportsWrite, a.generateReport))
	mux.HandleFunc("GET /api/reports/{id}", a.requirePerm(roles.ReportsWrite, a.getReport))
	mux.HandleFunc("GET /api/reports/{id}/export", a.requirePerm(roles.AuditExport, a.exportReport))
	mux.HandleFunc("DELETE /api/reports/{id}", a.requirePerm(roles.ReportsDelete, a.deleteReport))
	// Semantic review (F28): policy and risk-sample library are
	// admin/security policy (roles.Policy).
	mux.HandleFunc("GET /api/semantic-review", a.requirePerm(roles.Policy, a.getSemanticReview))
	mux.HandleFunc("POST /api/semantic-review", a.requirePerm(roles.Policy, a.updateSemanticReview))
	mux.HandleFunc("POST /api/semantic-review/samples", a.requirePerm(roles.Policy, a.addSemanticSample))
	mux.HandleFunc("DELETE /api/semantic-review/samples/{id}", a.requirePerm(roles.Policy, a.deleteSemanticSample))
	// Prompt injection (F39): policy is admin/security policy
	// (roles.Policy), same as F28.
	mux.HandleFunc("GET /api/injection", a.requirePerm(roles.Policy, a.getInjection))
	mux.HandleFunc("POST /api/injection", a.requirePerm(roles.Policy, a.updateInjection))
	// Smart routing (F30): policy and complexity-sample library are
	// admin/security policy (roles.Policy), same as F28.
	mux.HandleFunc("GET /api/auto-route", a.requirePerm(roles.Policy, a.getAutoRoute))
	mux.HandleFunc("POST /api/auto-route", a.requirePerm(roles.Policy, a.updateAutoRoute))
	mux.HandleFunc("POST /api/auto-route/samples", a.requirePerm(roles.Policy, a.addAutoRouteSample))
	mux.HandleFunc("DELETE /api/auto-route/samples/{id}", a.requirePerm(roles.Policy, a.deleteAutoRouteSample))
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

type handlerFunc func(w http.ResponseWriter, r *http.Request, user *store.User)

func (a *API) sessionUser(r *http.Request) (*store.User, bool) {
	h := r.Header.Get("Authorization")
	tok := strings.TrimPrefix(h, "Bearer ")
	uid, _, _, ok := a.auth.SessionUser(tok)
	if !ok {
		return nil, false
	}
	var user *store.User
	a.st.Read(func(st *store.State) {
		if u, ok := st.Users[uid]; ok {
			cp := *u
			user = &cp
		}
	})
	return user, user != nil
}

func (a *API) requireSession(fn handlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, ok := a.sessionUser(r)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		fn(w, r, u)
	}
}

func (a *API) requireAdmin(fn handlerFunc) http.HandlerFunc {
	return a.requireSession(func(w http.ResponseWriter, r *http.Request, u *store.User) {
		if !roles.IsAdminRole(u.Role) {
			writeErr(w, http.StatusForbidden, "admin role required")
			return
		}
		fn(w, r, u)
	})
}

// requirePerm guards an endpoint with one F26 permission from the
// roles matrix: the caller must hold it, whatever their role name is.
func (a *API) requirePerm(p roles.Permission, fn handlerFunc) http.HandlerFunc {
	return a.requireSession(func(w http.ResponseWriter, r *http.Request, u *store.User) {
		if !roles.Can(u.Role, p) {
			writeErr(w, http.StatusForbidden, "role "+u.Role+" lacks permission "+string(p))
			return
		}
		fn(w, r, u)
	})
}

// ---- endpoints ----

func (a *API) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	user, tok, err := a.auth.Login(in.Username, in.Password)
	if err != nil {
		// A lockout is audited as its own action (alertable, F5);
		// a plain bad password stays login_failed (noise, no alert).
		action := "login_failed"
		if errors.Is(err, auth.ErrAccountLocked) {
			action = "account_locked"
		}
		a.audit.Append(audit.Event{Actor: in.Username, Kind: "auth", Action: action, Decision: "block"})
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	a.audit.Append(audit.Event{Actor: user.Username, ActorID: user.ID, Kind: "auth", Action: "login", Decision: "allow"})
	writeJSON(w, http.StatusOK, map[string]any{
		"session": tok, "username": user.Username, "display_name": user.DisplayName,
		"department": user.Department, "role": user.Role,
	})
}

func (a *API) me(w http.ResponseWriter, r *http.Request, u *store.User) {
	writeJSON(w, http.StatusOK, map[string]any{
		"username": u.Username, "display_name": u.DisplayName,
		"department": u.Department, "role": u.Role,
	})
}

func (a *API) deviceStart(w http.ResponseWriter, r *http.Request) {
	var in struct {
		AgentType string `json:"agent_type"`
		Tier      string `json:"tier"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	tier := store.TierBYOA
	if in.Tier == "managed" {
		// Managed tier requires admin-issued enrollment in production;
		// night-one accepts the request but the approving user sees the
		// requested tier in the UI. Record it in audit either way.
		tier = store.TierManaged
	}
	if in.AgentType == "" {
		in.AgentType = "other"
	}
	dc := a.auth.StartDeviceCode(in.AgentType, tier)
	writeJSON(w, http.StatusOK, map[string]any{
		"code": dc.Code, "secret": dc.Secret, "expires_at": dc.ExpiresAt,
		"instructions": "Open the AgentGate web UI, sign in, and approve this code under Devices.",
	})
}

func (a *API) devicePoll(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code   string `json:"code"`
		Secret string `json:"secret"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	status, token := a.auth.PollDeviceCode(in.Code, in.Secret)
	resp := map[string]any{"status": status}
	if token != "" {
		resp["token"] = token
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *API) deviceApprove(w http.ResponseWriter, r *http.Request, u *store.User) {
	var in struct {
		Code       string `json:"code"`
		DeviceName string `json:"device_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	if in.DeviceName == "" {
		in.DeviceName = "agent device"
	}
	// Approval issues the token; a managed request that fails
	// attestation is downgraded to BYOA (backlog F14) rather than
	// refused. The downgrade is its own audit event so the F5 alert
	// pipeline can warn on it.
	var requestedTier store.Tier
	a.st.Read(func(st *store.State) {
		if dc, ok := st.DeviceCodes[in.Code]; ok {
			requestedTier = dc.Tier
		}
	})
	_, issuedTier, err := a.auth.ApproveDeviceCode(in.Code, u, in.DeviceName)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	verdict := ""
	a.st.Read(func(st *store.State) {
		if dc, ok := st.DeviceCodes[in.Code]; ok {
			verdict = dc.AttestVerdict
		}
	})
	a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, Kind: "auth", Action: "device_approved", Decision: "allow",
		Detail: map[string]string{"code": in.Code, "requested_tier": string(requestedTier),
			"issued_tier": string(issuedTier), "attest_verdict": verdict}})
	if issuedTier != requestedTier {
		reasons := ""
		a.st.Read(func(st *store.State) {
			if dc, ok := st.DeviceCodes[in.Code]; ok {
				reasons = strings.Join(dc.AttestReasons, ",")
			}
		})
		a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, Kind: "attestation", Action: "attest_downgrade", Decision: "allow",
			Detail: map[string]string{"code": in.Code, "requested_tier": string(requestedTier),
				"issued_tier": string(issuedTier), "reasons": reasons}})
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "approved",
		"issued_tier": string(issuedTier), "attest_verdict": verdict})
}

// channelView is the admin-facing channel shape: the stored fields
// plus runtime health (healthy | cooling_down | disabled). The
// encrypted key is never exposed.
// channelKeyView is one key of a channel as the console sees it: its
// stable index, masked value and disabled state. The plaintext key is
// never returned.
type channelKeyView struct {
	Index          int        `json:"index"`
	Masked         string     `json:"masked"`
	Disabled       bool       `json:"disabled"`
	DisabledReason string     `json:"disabled_reason,omitempty"`
	DisabledAt     *time.Time `json:"disabled_at,omitempty"`
	// F44: expiry metadata for the key asset view. ExpiresAt is nil
	// when the key never expires; DaysLeft is omitted then too.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	CreatedAt *time.Time `json:"created_at,omitempty"`
	DaysLeft  *int       `json:"days_left,omitempty"`
	Status    string     `json:"status"` // keylife status: none|ok|soon|urgent|expired
}

type channelView struct {
	ID                  string                      `json:"id"`
	Name                string                      `json:"name"`
	BaseURL             string                      `json:"base_url"`
	KeyMasked           string                      `json:"key_masked"`
	Keys                []channelKeyView            `json:"keys,omitempty"`
	Models              []string                    `json:"models"`
	Pricing             map[string]store.ModelPrice `json:"pricing,omitempty"`
	MaxDataLevel        store.DataLevel             `json:"max_data_level"`
	TrustType           store.TrustType             `json:"trust_type"`
	Weight              int                         `json:"weight"`
	Disabled            bool                        `json:"disabled"`
	Health              string                      `json:"health"`
	ConsecutiveFailures int                         `json:"consecutive_failures"`
	CooldownUntil       *time.Time                  `json:"cooldown_until,omitempty"`
}

func channelKeysView(ch *store.Channel) []channelKeyView {
	now := time.Now()
	out := make([]channelKeyView, 0, len(ch.Keys))
	for i, k := range ch.Keys {
		v := channelKeyView{Index: i, Masked: k.Masked, Disabled: k.Disabled, DisabledReason: k.DisabledReason,
			Status: string(keylife.StatusFor(k.ExpiresAt, now))}
		if !k.DisabledAt.IsZero() {
			t := k.DisabledAt
			v.DisabledAt = &t
		}
		if k.ExpiresAt != nil {
			t := *k.ExpiresAt
			v.ExpiresAt = &t
			d := keylife.DaysLeft(k.ExpiresAt, now)
			v.DaysLeft = &d
		}
		if !k.CreatedAt.IsZero() {
			t := k.CreatedAt
			v.CreatedAt = &t
		}
		out = append(out, v)
	}
	return out
}

func (a *API) listChannels(w http.ResponseWriter, r *http.Request, u *store.User) {
	var out []channelView
	now := time.Now()
	a.st.Read(func(st *store.State) {
		for _, ch := range st.Channels {
			v := channelView{ID: ch.ID, Name: ch.Name, BaseURL: ch.BaseURL,
				KeyMasked: ch.PrimaryMasked(), Keys: channelKeysView(ch),
				Models: ch.Models, Pricing: ch.Pricing, MaxDataLevel: ch.MaxDataLevel,
				TrustType: ch.TrustTypeOrDefault(),
				Weight:    ch.Weight, Disabled: ch.Disabled, Health: ch.Health(now),
				ConsecutiveFailures: ch.ConsecutiveFailures}
			if ch.Health(now) == "cooling_down" {
				t := ch.CooldownUntil
				v.CooldownUntil = &t
			}
			out = append(out, v)
		}
	})
	writeJSON(w, http.StatusOK, map[string]any{"channels": out})
}

func (a *API) createChannel(w http.ResponseWriter, r *http.Request, u *store.User) {
	var in struct {
		Name         string                      `json:"name"`
		BaseURL      string                      `json:"base_url"`
		APIKey       string                      `json:"api_key"`
		APIKeys      []string                    `json:"api_keys"`
		KeyExpiresAt string                      `json:"key_expires_at"`
		Models       []string                    `json:"models"`
		Pricing      map[string]store.ModelPrice `json:"pricing"`
		MaxDataLevel string                      `json:"max_data_level"`
		TrustType    string                      `json:"trust_type"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Name == "" || in.BaseURL == "" {
		writeErr(w, http.StatusBadRequest, "name and base_url required")
		return
	}
	// F13: per-model prices (USD per million tokens). A negative
	// price is a mistake, not a discount; more than a handful of
	// entries is a malformed payload, not a price list.
	if len(in.Pricing) > 32 {
		writeErr(w, http.StatusBadRequest, "too many pricing entries (max 32)")
		return
	}
	for model, p := range in.Pricing {
		if model == "" || p.InputPerMillion < 0 || p.OutputPerMillion < 0 {
			writeErr(w, http.StatusBadRequest, "pricing entries need a model name and non-negative prices")
			return
		}
	}
	if !strings.HasPrefix(in.BaseURL, "https://") && !strings.HasPrefix(in.BaseURL, "http://127.0.0.1") && !strings.HasPrefix(in.BaseURL, "http://localhost") {
		writeErr(w, http.StatusBadRequest, "base_url must be https (or loopback http for testing)")
		return
	}
	lvl, ok := store.ParseDataLevel(in.MaxDataLevel)
	if !ok {
		lvl = store.LevelInternal
	}
	// F17: trust type is explicit at creation; empty means signed cloud
	// (the previous default). An unknown value is rejected — a channel
	// must never silently fall back to a weaker trust assumption.
	tt := store.TrustSignedCloud
	if in.TrustType != "" {
		v, ok := store.ParseTrustType(in.TrustType)
		if !ok {
			writeErr(w, http.StatusBadRequest, "invalid trust_type (signed_cloud|dedicated_cloud|local_model)")
			return
		}
		tt = v
	}
	// F12: extra keys share the channel (round-robin, per-key disable).
	// The primary key is in.APIKey; when it is empty and extras were
	// given, the first extra becomes the primary so index 0 is never a
	// blank key while usable keys exist.
	plains := append([]string{in.APIKey}, in.APIKeys...)
	if plains[0] == "" && len(plains) > 1 {
		plains = plains[1:]
	}
	if len(plains) > store.MaxChannelKeys {
		writeErr(w, http.StatusBadRequest, "too many keys (max 10 per channel)")
		return
	}
	seen := map[string]bool{}
	for _, p := range plains {
		// A single empty primary key stays allowed (legacy: a channel
		// created without a key); an empty entry among several keys is
		// a mistake, not a key.
		if p == "" && len(plains) > 1 {
			writeErr(w, http.StatusBadRequest, "empty api key")
			return
		}
		if seen[p] {
			writeErr(w, http.StatusBadRequest, "duplicate api key")
			return
		}
		seen[p] = true
	}
	// F44: an expiry date applies to every key created with the
	// channel (a rotation set shares one expiry); it must be a
	// future RFC3339 timestamp.
	expiresAt, err := parseKeyExpiresAt(in.KeyExpiresAt, time.Now())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	keys := make([]store.ChannelKey, 0, len(plains))
	for _, p := range plains {
		enc, err := a.box.Encrypt(p)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "encrypt failed")
			return
		}
		keys = append(keys, store.ChannelKey{Enc: enc, Masked: secretbox.Mask(p),
			ExpiresAt: expiresAt, CreatedAt: time.Now()})
	}
	ch := &store.Channel{ID: store.NewID("ch"), Name: in.Name, BaseURL: in.BaseURL,
		Keys: keys, Models: in.Models, Pricing: in.Pricing, MaxDataLevel: lvl, TrustType: tt, Weight: 1}
	a.st.WithLock(func(st *store.State) { st.Channels[ch.ID] = ch })
	_ = a.st.Save()
	detail := map[string]string{"channel": ch.Name, "max_data_level": lvl.String(), "trust_type": string(tt)}
	if expiresAt != nil {
		detail["key_expires_at"] = expiresAt.Format(time.RFC3339)
	}
	a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, Kind: "admin", Action: "channel_created",
		Detail: detail})
	writeJSON(w, http.StatusCreated, map[string]any{"id": ch.ID, "key_masked": ch.PrimaryMasked(), "key_count": len(keys)})
}

// channelKeyParams resolves a channel and a key index from the URL.
// Keys are addressed by stable position (0 = primary), like new-api's
// per-index status list; deleting a key shifts the ones after it.
func (a *API) channelKeyParams(r *http.Request) (*store.Channel, int, bool) {
	idx, err := strconv.Atoi(r.PathValue("index"))
	if err != nil || idx < 0 {
		return nil, 0, false
	}
	var ch *store.Channel
	a.st.Read(func(st *store.State) { ch = st.Channels[r.PathValue("id")] })
	if ch == nil || idx >= len(ch.Keys) {
		return nil, 0, false
	}
	return ch, idx, true
}

func (a *API) addChannelKey(w http.ResponseWriter, r *http.Request, u *store.User) {
	var in struct {
		APIKey    string `json:"api_key"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.APIKey == "" {
		writeErr(w, http.StatusBadRequest, "api_key required")
		return
	}
	// F44: an optional expiry date for the new key.
	expiresAt, err := parseKeyExpiresAt(in.ExpiresAt, time.Now())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var ch *store.Channel
	a.st.Read(func(st *store.State) { ch = st.Channels[r.PathValue("id")] })
	if ch == nil {
		writeErr(w, http.StatusNotFound, "channel not found")
		return
	}
	if len(ch.Keys) >= store.MaxChannelKeys {
		writeErr(w, http.StatusBadRequest, "too many keys (max 10 per channel)")
		return
	}
	// Duplicate check decrypts the stored keys in memory (never logged
	// or returned) — masked forms alone cannot prove sameness.
	for _, k := range ch.Keys {
		if plain, err := a.box.Decrypt(k.Enc); err == nil && plain == in.APIKey {
			writeErr(w, http.StatusBadRequest, "duplicate api key")
			return
		}
	}
	enc, err := a.box.Encrypt(in.APIKey)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "encrypt failed")
		return
	}
	idx := len(ch.Keys)
	a.st.WithLock(func(st *store.State) {
		if c, ok := st.Channels[ch.ID]; ok {
			c.Keys = append(c.Keys, store.ChannelKey{Enc: enc, Masked: secretbox.Mask(in.APIKey),
				ExpiresAt: expiresAt, CreatedAt: time.Now()})
		}
	})
	_ = a.st.Save()
	detail := map[string]string{"channel": ch.Name, "key_index": strconv.Itoa(idx), "key_masked": secretbox.Mask(in.APIKey)}
	if expiresAt != nil {
		detail["key_expires_at"] = expiresAt.Format(time.RFC3339)
	}
	a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, Kind: "admin", Action: "channel_key_added",
		Detail: detail})
	writeJSON(w, http.StatusCreated, map[string]any{"index": idx, "key_masked": secretbox.Mask(in.APIKey)})
}

func (a *API) deleteChannelKey(w http.ResponseWriter, r *http.Request, u *store.User) {
	ch, idx, ok := a.channelKeyParams(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "channel or key not found")
		return
	}
	if len(ch.Keys) <= 1 {
		writeErr(w, http.StatusBadRequest, "cannot delete the last key of a channel")
		return
	}
	masked := ch.Keys[idx].Masked
	a.st.WithLock(func(st *store.State) {
		if c, ok := st.Channels[ch.ID]; ok {
			c.Keys = append(c.Keys[:idx], c.Keys[idx+1:]...)
		}
	})
	_ = a.st.Save()
	a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, Kind: "admin", Action: "channel_key_deleted",
		Detail: map[string]string{"channel": ch.Name, "key_index": strconv.Itoa(idx), "key_masked": masked}})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": idx})
}

func (a *API) setChannelKeyDisabled(w http.ResponseWriter, r *http.Request, u *store.User, disabled bool, action, reason string) {
	ch, idx, ok := a.channelKeyParams(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "channel or key not found")
		return
	}
	a.st.WithLock(func(st *store.State) {
		if c, ok := st.Channels[ch.ID]; ok {
			c.Keys[idx].Disabled = disabled
			if disabled {
				c.Keys[idx].DisabledReason = reason
				c.Keys[idx].DisabledAt = time.Now()
			} else {
				c.Keys[idx].DisabledReason = ""
				c.Keys[idx].DisabledAt = time.Time{}
			}
		}
	})
	_ = a.st.Save()
	a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, Kind: "admin", Action: action,
		Detail: map[string]string{"channel": ch.Name, "key_index": strconv.Itoa(idx), "key_masked": ch.Keys[idx].Masked, "reason": reason}})
	writeJSON(w, http.StatusOK, map[string]any{"index": idx, "disabled": disabled})
}

func (a *API) enableChannelKey(w http.ResponseWriter, r *http.Request, u *store.User) {
	a.setChannelKeyDisabled(w, r, u, false, "channel_key_enabled", "")
}

func (a *API) disableChannelKey(w http.ResponseWriter, r *http.Request, u *store.User) {
	var in struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	if in.Reason == "" {
		in.Reason = "disabled_by_admin"
	}
	a.setChannelKeyDisabled(w, r, u, true, "channel_key_disabled", in.Reason)
}

func (a *API) listSkills(w http.ResponseWriter, r *http.Request, u *store.User) {
	var out []*store.Skill
	a.st.Read(func(st *store.State) {
		for _, sk := range st.Skills {
			if sk.Status != "published" && u.Role != "admin" && sk.AuthorID != u.ID {
				continue
			}
			if sk.Scope != "*" && u.Role != "admin" {
				if !strings.Contains(","+sk.Scope+",", ","+u.Department+",") {
					continue
				}
			}
			cp := *sk
			out = append(out, &cp)
		}
	})
	writeJSON(w, http.StatusOK, map[string]any{"skills": out})
}

func (a *API) createSkill(w http.ResponseWriter, r *http.Request, u *store.User) {
	var in struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Content string `json:"content"`
		Scope   string `json:"scope"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Name == "" || in.Content == "" {
		writeErr(w, http.StatusBadRequest, "name and content required")
		return
	}
	if in.Scope == "" {
		in.Scope = u.Department
	}
	sum := sha256.Sum256([]byte(in.Content))
	sk := &store.Skill{ID: store.NewID("sk"), Name: in.Name, Version: in.Version, Content: in.Content,
		Scope: in.Scope, Status: "in_review", AuthorID: u.ID, Checksum: hex.EncodeToString(sum[:]), UpdatedAt: time.Now()}
	a.st.WithLock(func(st *store.State) { st.Skills[sk.ID] = sk })
	_ = a.st.Save()
	a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, Kind: "admin", Action: "skill_submitted",
		Detail: map[string]string{"skill": sk.Name, "version": sk.Version}})
	writeJSON(w, http.StatusCreated, map[string]any{"id": sk.ID, "status": sk.Status, "checksum": sk.Checksum})
}

func (a *API) reviewSkill(w http.ResponseWriter, r *http.Request, u *store.User) {
	id := r.PathValue("id")
	var in struct {
		Approve bool `json:"approve"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	var status string
	a.st.WithLock(func(st *store.State) {
		if sk, ok := st.Skills[id]; ok {
			if in.Approve {
				sk.Status = "published"
			} else {
				sk.Status = "rejected"
			}
			status = sk.Status
		}
	})
	if status == "" {
		writeErr(w, http.StatusNotFound, "skill not found")
		return
	}
	_ = a.st.Save()
	a.audit.Append(audit.Event{Actor: u.Username, ActorID: u.ID, Kind: "admin", Action: "skill_reviewed",
		Detail: map[string]string{"skill_id": id, "result": status}})
	writeJSON(w, http.StatusOK, map[string]any{"status": status})
}

func (a *API) requireTokenOrSession(fn handlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if u, ok := a.sessionUser(r); ok {
			fn(w, r, u)
			return
		}
		h := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if _, user, ok := a.auth.ResolveToken(h); ok {
			fn(w, r, user)
			return
		}
		writeErr(w, http.StatusUnauthorized, "unauthorized")
	}
}

func (a *API) downloadSkill(w http.ResponseWriter, r *http.Request, u *store.User) {
	id := r.PathValue("id")
	var sk *store.Skill
	a.st.Read(func(st *store.State) {
		if s, ok := st.Skills[id]; ok && s.Status == "published" {
			cp := *s
			sk = &cp
		}
	})
	if sk == nil {
		writeErr(w, http.StatusNotFound, "skill not found or not published")
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("X-Skill-Checksum", sk.Checksum)
	_, _ = w.Write([]byte(sk.Content))
}

func (a *API) queryAudit(w http.ResponseWriter, r *http.Request, u *store.User) {
	events := a.audit.Query(r.URL.Query().Get("kind"), r.URL.Query().Get("actor"), 200)
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (a *API) verifyAudit(w http.ResponseWriter, r *http.Request, u *store.User) {
	writeJSON(w, http.StatusOK, map[string]any{"chain_valid": a.audit.Verify()})
}
