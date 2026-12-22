package guard

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/myjnathan/agentgate/internal/normalize"
	"github.com/myjnathan/agentgate/internal/store"
)

// Category of a detection.
type Category string

const (
	CatCredential Category = "credential" // API keys, passwords, tokens
	CatPII        Category = "pii"        // ID card, phone, email, bank card
	CatCustom     Category = "custom"     // enterprise-defined words (project codes, client names)
	CatBanned     Category = "banned"     // sensitive/banned words: always blocked
)

// Finding is one detected sensitive span.
type Finding struct {
	Category Category `json:"category"`
	Kind     string   `json:"kind"` // e.g. cn_id_card, email, api_key, custom_word
	Value    string   `json:"-"`    // the matched text (never logged in plaintext)
	Start    int      `json:"start"`
	End      int      `json:"end"`
	// Level is the data level this finding implies.
	Level store.DataLevel `json:"level"`
}

// Detector finds sensitive spans in text.
type Detector struct {
	banned     *AhoCorasick
	custom     *AhoCorasick
	bannedNorm *AhoCorasick // banned words, normalized for keyword matching (F29)
	customNorm *AhoCorasick // custom words, normalized for keyword matching (F29)
	regexps    []struct {
		re    *regexp.Regexp
		kind  string
		cat   Category
		level store.DataLevel
		group int // capture group holding the sensitive span; 0 = whole match
	}
}

var builtinPatterns = []struct {
	pat   string
	kind  string
	cat   Category
	level store.DataLevel
	group int
}{
	{`\b(?:sk|rk|pk)-[A-Za-z0-9_\-]{16,}\b`, "api_key", CatCredential, store.LevelConfidential, 0},
	{`\bAKIA[0-9A-Z]{16}\b`, "aws_access_key", CatCredential, store.LevelConfidential, 0},
	{`\bgh[pousr]_[A-Za-z0-9]{30,}\b`, "github_token", CatCredential, store.LevelConfidential, 0},
	// NB: \b is ASCII-only in Go regexp and CJK characters are
	// non-word characters, so `\b密码` could never match at a string
	// start or after CJK text. The boundary is therefore required
	// only for the ASCII alternatives (F29 fix).
	{`(?i)(?:\b(?:password|passwd|pwd)|密码)\s*[:=]\s*\S{4,}`, "password_assignment", CatCredential, store.LevelConfidential, 0},
	{`\b[1-9]\d{5}(?:18|19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b`, "cn_id_card", CatPII, store.LevelConfidential, 0},
	{`\b1[3-9]\d{9}\b`, "cn_mobile", CatPII, store.LevelInternal, 0},
	{`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`, "email", CatPII, store.LevelInternal, 0},
	{`\b(?:\d[ -]?){15,18}\d\b`, "bank_card_like", CatPII, store.LevelConfidential, 0},
	// Personal compensation is confidential (Nathan, 2026-12-19): the
	// amount next to a salary keyword is the sensitive span, the keyword
	// itself stays so the cloud can still reason about the task.
	{`(?:月薪|年薪|工资|薪酬|薪资|年终奖|奖金|总包|到手|税前|税后)[^0-9]{0,6}([0-9][0-9,.]*\s*(?:万元|万|元|k|K)?)`, "salary_amount", CatPII, store.LevelConfidential, 1},
	{`([0-9][0-9,.]*\s*(?:万元|万|元))[^0-9]{0,4}(?:月薪|年薪|工资|薪酬|薪资|年终奖|奖金|总包)`, "salary_amount", CatPII, store.LevelConfidential, 1},
	// Contract and deal amounts are confidential (Nathan, 2026-12-19):
	// same keyword+amount shape as salary. Public list prices carry no
	// such keyword and stay readable.
	{`(?:合同金额|合同价|成交价|采购价|成本价|底价|报价|标的额|中标价|签约金额)[^0-9]{0,6}([0-9][0-9,.]*\s*(?:亿元|亿|万元|万|元)?)`, "contract_amount", CatPII, store.LevelConfidential, 1},
	{`([0-9][0-9,.]*\s*(?:亿元|亿|万元|万|元))[^0-9]{0,4}(?:合同金额|合同价|成交价|标的额|中标价|签约金额)`, "contract_amount", CatPII, store.LevelConfidential, 1},
	// Account numbers: keyword + digit run. Bare digit runs are already
	// covered by bank_card_like at 16-19 digits; this catches shorter
	// enterprise/internal account numbers named as such.
	{`(?:银行账号|对公账户|收款账号|付款账号|账号|账户|卡号)[^0-9]{0,4}([0-9][0-9 -]{7,24}[0-9])`, "account_number", CatPII, store.LevelConfidential, 1},
	// Unified social credit code (18 chars) and license plates.
	{`\b[0-9A-HJ-NPQRTUWXY]{2}\d{6}[0-9A-HJ-NPQRTUWXY]{10}\b`, "credit_code", CatPII, store.LevelConfidential, 0},
	{`[京津沪渝冀豫云辽黑湘皖鲁新苏浙赣鄂桂甘晋蒙陕吉闽贵粤青藏川宁琼使领][A-Z][A-HJ-NP-Z0-9]{5,6}`, "license_plate", CatPII, store.LevelConfidential, 0},
	// Passport number next to its keyword.
	{`(?:护照号|护照号码|passport)[^0-9A-Za-z]{0,4}([A-Za-z][0-9]{8})`, "passport_number", CatPII, store.LevelConfidential, 1},
}

// NewDetector builds a detector from banned and custom word lists.
func NewDetector(bannedWords, customWords []string) *Detector {
	d := &Detector{
		banned:     NewAhoCorasick(bannedWords),
		custom:     NewAhoCorasick(customWords),
		bannedNorm: NewAhoCorasick(normalizeWords(bannedWords)),
		customNorm: NewAhoCorasick(normalizeWords(customWords)),
	}
	for _, bp := range builtinPatterns {
		d.regexps = append(d.regexps, struct {
			re    *regexp.Regexp
			kind  string
			cat   Category
			level store.DataLevel
			group int
		}{regexp.MustCompile(bp.pat), bp.kind, bp.cat, bp.level, bp.group})
	}
	return d
}

// Scan returns all findings in text, sorted by position.
//
// The original text is scanned first, exactly as before; then the two
// normalized views (F29) are scanned and any extra findings are mapped
// back to the original spans and merged in. Normalization can only add
// findings, never remove one: a hit the original pass already found is
// kept as-is, and a normalized hit overlapping it is dropped.
func (d *Detector) Scan(text string) []Finding {
	var out []Finding
	for _, w := range d.banned.Find(text) {
		if i := strings.Index(text, w); i >= 0 {
			out = append(out, Finding{Category: CatBanned, Kind: "banned_word", Value: w, Start: i, End: i + len(w), Level: store.LevelSecret})
		}
	}
	for _, w := range d.custom.Find(text) {
		idx := 0
		for {
			i := strings.Index(text[idx:], w)
			if i < 0 {
				break
			}
			s := idx + i
			out = append(out, Finding{Category: CatCustom, Kind: "custom_word", Value: w, Start: s, End: s + len(w), Level: store.LevelConfidential})
			idx = s + len(w)
		}
	}
	for _, rp := range d.regexps {
		for _, loc := range rp.re.FindAllStringSubmatchIndex(text, -1) {
			start, end := loc[0], loc[1]
			if rp.group > 0 && loc[2*rp.group] >= 0 {
				start, end = loc[2*rp.group], loc[2*rp.group+1]
			}
			out = append(out, Finding{Category: rp.cat, Kind: rp.kind, Value: text[start:end], Start: start, End: end, Level: rp.level})
		}
	}
	out = append(out, d.scanNormalized(text, out)...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	// One span, one finding: the same digits can match several kinds
	// (an ID card is also credit-code-shaped; a named account number is
	// also bank_card_like). Keep the first — pattern order is the
	// priority — so counts and placeholders stay stable.
	deduped := out[:0]
	for _, f := range out {
		if n := len(deduped); n > 0 && deduped[n-1].Start == f.Start && deduped[n-1].End == f.End {
			continue
		}
		deduped = append(deduped, f)
	}
	return deduped
}

// normalizeWords folds a word list the same way the keyword view folds
// text, so list entries and deformed input meet in the middle.
// Entries that fold to nothing (e.g. a word made only of separators)
// can never match and are dropped.
func normalizeWords(words []string) []string {
	var out []string
	for _, w := range words {
		if n := normalize.Keywords(w).Text; n != "" {
			out = append(out, n)
		}
	}
	return out
}

// scanNormalized re-runs detection on the normalized views of text and
// returns the extra findings, mapped back to spans in the original
// text. Word lists run on the keyword view (separators stripped);
// regexes run on both views — the keyword view catches values split by
// separators ("138-0000-0000"), the pattern view catches values whose
// punctuation is part of the pattern ("ｓｋ-…" folds to "sk-…",
// "ａ＠ｂ．ｃｏｍ" to "a@b.com"). Value is always the original span,
// so redaction replaces (and restore returns) exactly what the user
// typed, separators included.
func (d *Detector) scanNormalized(text string, existing []Finding) []Finding {
	var extra []Finding
	// add keeps a candidate only when it overlaps no finding already
	// collected: the same hit in the original text, or an earlier
	// normalized hit covering the same span. Overlap would corrupt
	// Redact (it replaces spans right-to-left) and double-count.
	add := func(f Finding) {
		for _, e := range existing {
			if f.Start < e.End && e.Start < f.End {
				return
			}
		}
		for _, e := range extra {
			if f.Start < e.End && e.Start < f.End {
				return
			}
		}
		extra = append(extra, f)
	}
	wordHits := func(view normalize.Normalized, ac *AhoCorasick, cat Category, kind string, lvl store.DataLevel) {
		for _, w := range ac.Find(view.Text) {
			for _, span := range allOccurrences(view.Text, w) {
				s, e := view.MapByteRange(span[0], span[1])
				add(Finding{Category: cat, Kind: kind, Value: text[s:e], Start: s, End: e, Level: lvl})
			}
		}
	}
	regexHits := func(view normalize.Normalized) {
		for _, rp := range d.regexps {
			for _, loc := range rp.re.FindAllStringSubmatchIndex(view.Text, -1) {
				start, end := loc[0], loc[1]
				if rp.group > 0 && loc[2*rp.group] >= 0 {
					start, end = loc[2*rp.group], loc[2*rp.group+1]
				}
				s, e := view.MapByteRange(start, end)
				add(Finding{Category: rp.cat, Kind: rp.kind, Value: text[s:e], Start: s, End: e, Level: rp.level})
			}
		}
	}
	if kw := normalize.Keywords(text); kw.Text != "" {
		wordHits(kw, d.bannedNorm, CatBanned, "banned_word", store.LevelSecret)
		wordHits(kw, d.customNorm, CatCustom, "custom_word", store.LevelConfidential)
		regexHits(kw)
	}
	if pt := normalize.Patterns(text); pt.Text != "" {
		regexHits(pt)
	}
	return extra
}

// allOccurrences returns every [start, end) byte span of word in text.
func allOccurrences(text, word string) [][2]int {
	var spans [][2]int
	idx := 0
	for {
		i := strings.Index(text[idx:], word)
		if i < 0 {
			break
		}
		s := idx + i
		spans = append(spans, [2]int{s, s + len(word)})
		idx = s + len(word)
	}
	return spans
}

// Classify returns the highest data level implied by findings.
func Classify(findings []Finding) store.DataLevel {
	lvl := store.LevelPublic
	for _, f := range findings {
		if f.Level > lvl {
			lvl = f.Level
		}
	}
	return lvl
}

// Redact replaces each finding with a reversible placeholder and returns
// the redacted text plus the mapping (placeholder -> original). The
// mapping must never leave the trust boundary that created it
// (endpoint sidecar or the enterprise gateway).
func Redact(text string, findings []Finding) (string, map[string]string) {
	r := NewRedactor()
	out := r.Redact(text, findings)
	return out, r.Mapping()
}

// Redactor keeps placeholder numbering stable across many texts of one
// request, so the same value always maps to the same placeholder —
// whether it appears in message content or in a tool_calls argument.
// Numbering per Redact call would collide when mappings are merged
// (each call restarts at _1), so a request is redacted through a single
// Redactor.
//
// Identity is canonical, not textual (F32, Kong AI PII Sanitizer's
// "identical values receive the same placeholder"): the same logical
// value in different surface forms — "138-0000-0000" vs "13800000000",
// an email in different case, a custom word with separators inserted
// ("XH 200" vs "XH-200") — maps to one placeholder, so the model can
// still corefer ("call that number again") instead of seeing two
// unrelated entities. Credentials are the exception: keys and tokens
// are case-sensitive, so only an exact match reuses a placeholder.
//
// The mapping lives only in this Redactor (single-request memory, never
// persisted); Restore returns the first-seen surface form for a logical
// value, so a repeated value comes back in the format it first appeared
// in — the value is identical, only its formatting is normalized.
type Redactor struct {
	seen map[string]string // canonical value -> placeholder
	used map[string]string // placeholder -> original value (first-seen surface form)
}

// NewRedactor returns an empty Redactor.
func NewRedactor() *Redactor {
	return &Redactor{seen: map[string]string{}, used: map[string]string{}}
}

// canonicalKey returns the identity a finding is filed under. PII and
// custom words fold to the F29 keyword view (separators stripped,
// fullwidth folded, lowercased), so surface variants of one value share
// a placeholder; credentials keep the exact string because keys and
// tokens are case-sensitive. The category prefixes the key so a value
// filed under two categories can never collide. A value that folds to
// nothing falls back to its exact string.
func canonicalKey(f Finding) string {
	if f.Category == CatCredential {
		return string(f.Category) + "\x00" + f.Value
	}
	if k := normalize.Keywords(f.Value).Text; k != "" {
		return string(f.Category) + "\x00" + k
	}
	return string(f.Category) + "\x00" + f.Value
}

// Redact replaces findings in text with placeholders, reusing the
// placeholder of any value seen before in this Redactor.
func (r *Redactor) Redact(text string, findings []Finding) string {
	// Drop overlapping spans (keep earliest/longest); banned words are
	// blocked upstream, never redacted through. Overlaps are real: an
	// 18-digit ID card also matches bank_card_like, and replacing both
	// spans right-to-left corrupts the text around them (found by the
	// evals/ starter cases, 2026-12-19).
	var candidates []Finding
	for _, f := range findings {
		if f.Category == CatBanned {
			continue
		}
		candidates = append(candidates, f)
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].Start != candidates[j].Start {
			return candidates[i].Start < candidates[j].Start
		}
		return candidates[i].End > candidates[j].End
	})
	var spans []Finding
	coveredUntil := -1
	for _, f := range candidates {
		if f.Start < coveredUntil {
			continue
		}
		spans = append(spans, f)
		coveredUntil = f.End
	}
	// Document order: the first occurrence of a logical value fixes
	// both its placeholder and the surface form Restore returns.
	sort.SliceStable(spans, func(i, j int) bool { return spans[i].Start < spans[j].Start })
	for _, f := range spans {
		key := canonicalKey(f)
		if _, ok := r.seen[key]; !ok {
			ph := fmt.Sprintf("<%s_%d>", strings.ToUpper(string(f.Category)), len(r.seen)+1)
			r.seen[key] = ph
			r.used[ph] = f.Value
		}
	}
	// Replace right-to-left so earlier spans stay valid.
	sort.SliceStable(spans, func(i, j int) bool { return spans[i].Start > spans[j].Start })
	out := text
	for _, f := range spans {
		ph := r.seen[canonicalKey(f)]
		out = out[:f.Start] + ph + out[f.End:]
	}
	return out
}

// Mapping returns the placeholder -> original map accumulated so far.
func (r *Redactor) Mapping() map[string]string {
	out := make(map[string]string, len(r.used))
	for k, v := range r.used {
		out[k] = v
	}
	return out
}

// MaxPlaceholderLength returns the longest byte length a placeholder
// from mapping can occupy on the wire, counting the JSON-escaped form
// (\u003c…\u003e) upstream encoders produce. Streaming restore must
// hold back at least this many trailing bytes so a placeholder split
// across SSE chunks is never emitted half-restored.
func MaxPlaceholderLength(mapping map[string]string) int {
	n := 0
	for k := range mapping {
		if len(k) > n {
			n = len(k)
		}
		esc := strings.NewReplacer("<", `\u003c`, ">", `\u003e`, "&", `\u0026`).Replace(k)
		if len(esc) > n {
			n = len(esc)
		}
	}
	return n
}

// Restore reverses Redact on a model response.
func Restore(text string, mapping map[string]string) string {
	// Longest placeholders first to avoid partial replacement.
	keys := make([]string, 0, len(mapping))
	for k := range mapping {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	for _, k := range keys {
		text = strings.ReplaceAll(text, k, mapping[k])
		// Upstream JSON encoders may HTML-escape < and > in the
		// placeholder (\u003cPII_1\u003e); restore that form too.
		esc := strings.NewReplacer("<", `\u003c`, ">", `\u003e`, "&", `\u0026`).Replace(k)
		if esc != k {
			text = strings.ReplaceAll(text, esc, mapping[k])
		}
	}
	return text
}
