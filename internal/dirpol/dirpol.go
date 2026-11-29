// Package dirpol implements the sensitive-directory access policy
// (backlog F42): directory data level x agent tier -> allow /
// summary-only / deny.
//
// The directory -> level registry is shared with F18: one mapping,
// two consumers. The server owns the registry (folder name -> data
// level, from store.KBFolderSource); the endpoint binds its local
// paths to those folder names in sidecar config, and the server
// snapshot carries the name -> level table. This package only
// evaluates: it never reads the registry itself and never touches
// disk except for the path resolution the caller asks for.
//
// Decision rule (derived from kb.MaxLevelForTier, the same tier
// contract the knowledge base uses — managed reads raw up to
// confidential, BYOA up to internal; the two must stay in sync):
//
//	level <= raw max for the tier  -> allow (raw content)
//	level == raw max + 1           -> summary (extractive summary only)
//	level > raw max + 1            -> deny
//
// So a managed agent reads a confidential folder raw and gets only
// a summary of a secret one; a BYOA agent gets a summary of a
// confidential folder and is denied a secret one.
//
// Unregistered rule (backlog F42, settled in docs/dir-access-policy.md):
// a directory with no binding is treated as public — readable by
// either tier — and the read is audited with registered=false so an
// admin can see it and register the folder. The read is still
// DLP-scanned by the caller (banned words block regardless of
// registration). The alternative (deny unregistered) would push
// agents to bypass the managed read path entirely, which is worse
// governance than an audited public-level read.
package dirpol

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/myjnathan/agentgate/internal/store"
)

// Decision is the outcome of a directory access evaluation.
type Decision string

const (
	// DecisionAllow returns the raw file content.
	DecisionAllow Decision = "allow"
	// DecisionSummary returns an extractive summary only; the raw
	// text never leaves the terminal.
	DecisionSummary Decision = "summary"
	// DecisionDeny refuses the read.
	DecisionDeny Decision = "deny"
)

// Binding maps one local directory on the endpoint to a registered
// folder name on the server. Levels live only on the server; the
// binding is endpoint deployment config (the same shared folder is
// mounted at different paths on different machines).
type Binding struct {
	Path   string `json:"path"`   // local directory (absolute)
	Folder string `json:"folder"` // registered folder name on the server
}

// Outcome is one evaluation result.
type Outcome struct {
	Decision Decision
	// Level is the effective data level of the directory (public
	// for unregistered directories).
	Level store.DataLevel
	// Registered reports whether the directory is bound to a folder
	// the server knows about.
	Registered bool
	// Folder is the bound folder name, "" when unbound.
	Folder string
	// Reason is a stable code for the audit detail (never a path
	// fragment beyond the directory itself, never file content).
	Reason string
}

// MaxBindings is the cap on local directory bindings: a terminal
// with more bindings than this is misconfigured, not governed.
const MaxBindings = 64

// MaxSummaryChars caps an extractive summary (backlog F42): a
// summary is a pointer into the document, not a second copy of it.
const MaxSummaryChars = 2000

// ValidateBindings checks local directory bindings. Paths must be
// absolute (after cleaning); folder names must be non-empty; the
// cleaned paths must be unique — two bindings for the same directory
// would make the evaluation ambiguous.
func ValidateBindings(bindings []Binding) error {
	if len(bindings) > MaxBindings {
		return fmt.Errorf("too many directory bindings (max %d)", MaxBindings)
	}
	seen := make(map[string]bool, len(bindings))
	for _, b := range bindings {
		if b.Folder == "" || len(b.Folder) > 128 {
			return fmt.Errorf("directory binding folder must be 1-128 characters")
		}
		if !filepath.IsAbs(b.Path) {
			return fmt.Errorf("directory binding path %q must be absolute", b.Path)
		}
		clean := filepath.Clean(b.Path)
		if len(clean) > 1024 {
			return fmt.Errorf("directory binding path too long")
		}
		if seen[clean] {
			return fmt.Errorf("duplicate directory binding for %q", clean)
		}
		seen[clean] = true
	}
	return nil
}

// ParseBinding parses one "local-path=folder-name" pair as written
// by ag-setup -dir (backlog F42 slice 3). The split is on the first
// "=" so folder names may contain "=". The result is validated the
// same way as ValidateBindings: absolute path, non-empty folder.
func ParseBinding(s string) (Binding, error) {
	i := strings.Index(s, "=")
	if i <= 0 || i == len(s)-1 {
		return Binding{}, fmt.Errorf("directory binding must be local-path=folder-name")
	}
	b := Binding{Path: filepath.Clean(strings.TrimSpace(s[:i])), Folder: strings.TrimSpace(s[i+1:])}
	if err := ValidateBindings([]Binding{b}); err != nil {
		return Binding{}, err
	}
	return b, nil
}

// maxRawLevel is the highest data level a tier may read raw — the
// same tier contract as kb.MaxLevelForTier (managed: confidential,
// BYOA: internal). An unknown tier reads as BYOA (fail-closed).
func maxRawLevel(tier store.Tier) store.DataLevel {
	if tier == store.TierManaged {
		return store.LevelConfidential
	}
	return store.LevelInternal
}

// LookupBinding returns the longest matching local binding for an
// already-resolved absolute path, or nil when the path is bound to
// no registered folder. A match must fall on a directory boundary:
// /data/secret2 is NOT under /data/secret.
func LookupBinding(path string, bindings []Binding) *Binding {
	var best *Binding
	bestLen := -1
	for i := range bindings {
		bp := filepath.Clean(bindings[i].Path)
		if path == bp || strings.HasPrefix(path, bp+string(filepath.Separator)) {
			if len(bp) > bestLen {
				bestLen = len(bp)
				best = &bindings[i]
			}
		}
	}
	return best
}

// Evaluate decides a read of the already-resolved absolute path
// (see Resolve). bindings are the endpoint's local directory
// bindings; levels maps registered folder names to their server
// data level. The longest matching binding wins; a binding whose
// folder the server no longer knows is treated as unregistered
// (public), so a renamed or deleted folder silently degrades to
// the audited public path instead of failing open to a level.
func Evaluate(path string, tier store.Tier, bindings []Binding, levels map[string]store.DataLevel) Outcome {
	best := LookupBinding(path, bindings)
	if best == nil {
		return Outcome{Decision: DecisionAllow, Level: store.LevelPublic,
			Registered: false, Reason: "unregistered"}
	}
	lvl, ok := levels[best.Folder]
	if !ok {
		return Outcome{Decision: DecisionAllow, Level: store.LevelPublic,
			Registered: false, Folder: best.Folder, Reason: "folder_unknown"}
	}
	return decide(lvl, tier, best.Folder, true)
}

// decide applies the level x tier matrix.
func decide(lvl store.DataLevel, tier store.Tier, folder string, registered bool) Outcome {
	max := maxRawLevel(tier)
	switch {
	case lvl <= max:
		return Outcome{Decision: DecisionAllow, Level: lvl,
			Registered: registered, Folder: folder, Reason: "within_tier"}
	case lvl == max+1:
		return Outcome{Decision: DecisionSummary, Level: lvl,
			Registered: registered, Folder: folder, Reason: "above_tier_summary"}
	default:
		return Outcome{Decision: DecisionDeny, Level: lvl,
			Registered: registered, Folder: folder, Reason: "above_tier_deny"}
	}
}

// Resolve turns a requested path into the absolute path the policy
// evaluates: absolute, cleaned, symlinks resolved. Symlink
// resolution is the anti-bypass half — a link inside a public
// directory pointing at a secret file must be judged as the secret
// file, not as the public link. A missing file errors (the caller
// maps it to 404); a path that cannot be resolved errors.
func Resolve(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("path is required")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("invalid path: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	return resolved, nil
}

// Summary builds the extractive summary a summary-only decision
// returns: the file's leading non-empty lines, capped at
// MaxSummaryChars, cut on a rune boundary. No model is involved,
// so the summary cannot leak through a generation channel; the
// caller still DLP-scans it before returning (banned words block,
// PII is desensitized).
func Summary(text string, maxChars int) string {
	if maxChars <= 0 {
		maxChars = MaxSummaryChars
	}
	var lines []string
	used := 0
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimRight(ln, " \t\r")
		if strings.TrimSpace(ln) == "" {
			continue
		}
		runes := []rune(ln)
		if used+len(runes)+1 > maxChars {
			// A first line longer than the cap is cut at the
			// cap (on a rune boundary); later lines just end
			// the summary at a line boundary.
			if len(lines) == 0 {
				lines = append(lines, string(runes[:maxChars]))
			}
			break
		}
		lines = append(lines, ln)
		used += len(runes) + 1
	}
	return strings.Join(lines, "\n")
}
