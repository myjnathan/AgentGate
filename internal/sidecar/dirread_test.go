package sidecar_test

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/myjnathan/agentgate/internal/dirpol"
	"github.com/myjnathan/agentgate/internal/sidecar"
	"github.com/myjnathan/agentgate/internal/terminal"
)

// dirFixture is four local directories bound to the four data
// levels, plus one unbound directory. The confidential file is long
// on purpose: its sensitive tail sits past the 2000-char summary
// cap, so a summary-only answer must not contain it.
type dirFixture struct {
	root     string
	files    map[string]string
	bindings []dirpol.Binding
	dirs     []terminal.DirMapping
}

func setupDirs(t *testing.T) dirFixture {
	t.Helper()
	root := t.TempDir()
	f := dirFixture{root: root, files: map[string]string{}}
	write := func(dir, name, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(root, dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		f.files[dir] = p
	}
	write("public", "note.md", "公开备忘：周会时间是周五下午三点。\n请各部门准时参加。\n")
	write("internal", "rule.md", "内部制度：考勤与请假制度。\n第一条：工作时间为 9:00-18:00。\n")
	var conf strings.Builder
	conf.WriteString("机密计划概要\n")
	for i := 0; i < 120; i++ {
		conf.WriteString("本行是填充内容，用于把摘要推过截断点。\n")
	}
	conf.WriteString("裁员名单：张三、李四。\n")
	write("confidential", "plan.md", conf.String())
	write("secret", "vault.md", "绝密口令：XH-999。\n第二行：只有三人知道。\n")
	write("other", "random.txt", "路人文件：与任何登记文件夹无关。\n")
	f.bindings = []dirpol.Binding{
		{Path: filepath.Join(root, "public"), Folder: "公开资料"},
		{Path: filepath.Join(root, "internal"), Folder: "内部制度"},
		{Path: filepath.Join(root, "confidential"), Folder: "机密资料"},
		{Path: filepath.Join(root, "secret"), Folder: "绝密资料"},
	}
	f.dirs = []terminal.DirMapping{
		{Name: "公开资料", Level: "public"},
		{Name: "内部制度", Level: "internal"},
		{Name: "机密资料", Level: "confidential"},
		{Name: "绝密资料", Level: "secret"},
	}
	return f
}

func readFile(t *testing.T, base, token, path string) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"path": path})
	req, _ := http.NewRequest("POST", base+"/v1/files/read", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func errCode(out map[string]any) string {
	if e, ok := out["error"].(map[string]any); ok {
		if c, ok := e["code"].(string); ok {
			return c
		}
	}
	return ""
}

// startDirSidecar builds a sidecar with directory bindings and
// waits until the server policy snapshot (folder -> level table)
// has landed from the fake gateway.
func startDirSidecar(t *testing.T, f dirFixture, tier string) (*sidecar.Server, string, *fakeGateway) {
	t.Helper()
	// The banned word comes from the server policy snapshot, the
	// same path production takes: a refresh replaces the startup
	// word list, so a locally-configured word alone would stop
	// blocking after the first refresh.
	gw := &fakeGateway{policyBanned: []string{"违禁词"}, policyDirs: f.dirs}
	srv, s := startSidecarServer(t, gw, sidecar.Config{
		AgentTier:   tier,
		Directories: f.bindings,
		BannedWords: []string{"违禁词"},
	})
	// A chat request carries the token that triggers the policy
	// refresh; the request itself is judged by the startup list.
	if code, _ := postChat(t, s.URL, "tok", "mock-eco", "hello"); code != 200 {
		t.Fatalf("setup chat: got %d", code)
	}
	waitFor(t, "policy refresh", func() bool {
		return sidecarStatus(t, s.URL).PolicySource == "gateway"
	})
	return srv, s.URL, gw
}

func TestFileReadMatrix(t *testing.T) {
	f := setupDirs(t)
	_, base, _ := startDirSidecar(t, f, "byoa")

	// Public + internal read raw for BYOA.
	if code, out := readFile(t, base, "tok", f.files["public"]); code != 200 ||
		out["decision"] != "allow" || !strings.Contains(out["content"].(string), "周会") {
		t.Fatalf("public BYOA: got %d %v", code, out)
	}
	if code, out := readFile(t, base, "tok", f.files["internal"]); code != 200 ||
		out["decision"] != "allow" || out["registered"] != true {
		t.Fatalf("internal BYOA: got %d %v", code, out)
	}
	// Confidential is summary-only for BYOA: no "content" key,
	// the heading is there, the sensitive tail past the cap is not.
	if code, out := readFile(t, base, "tok", f.files["confidential"]); code != 200 ||
		out["decision"] != "summary" {
		t.Fatalf("confidential BYOA: got %d %v", code, out)
	} else {
		sum, _ := out["summary"].(string)
		if _, hasContent := out["content"]; hasContent {
			t.Fatalf("summary must not carry raw content: %v", out)
		}
		if !strings.Contains(sum, "机密计划概要") || strings.Contains(sum, "裁员名单") {
			t.Fatalf("summary must keep the head and drop the tail: %q", sum)
		}
	}
	// Secret is denied for BYOA.
	if code, out := readFile(t, base, "tok", f.files["secret"]); code != 403 ||
		errCode(out) != "dir_read_denied" {
		t.Fatalf("secret BYOA: got %d %v, want 403 dir_read_denied", code, out)
	}
	// Unregistered directories read as public and say so.
	if code, out := readFile(t, base, "tok", f.files["other"]); code != 200 ||
		out["decision"] != "allow" || out["registered"] != false || out["level"] != "public" {
		t.Fatalf("unregistered: got %d %v", code, out)
	}
	// A banned word blocks even an otherwise allowed read.
	banned := filepath.Join(f.root, "public", "banned.md")
	_ = os.WriteFile(banned, []byte("这行包含违禁词，请拦截。\n"), 0o644)
	if code, out := readFile(t, base, "tok", banned); code != 403 ||
		errCode(out) != "dir_read_blocked" {
		t.Fatalf("banned word: got %d %v, want 403 dir_read_blocked", code, out)
	}
	// Missing file, directory path, non-text and oversized files.
	if code, out := readFile(t, base, "tok", filepath.Join(f.root, "nope.md")); code != 404 ||
		errCode(out) != "dir_read_not_found" {
		t.Fatalf("missing: got %d %v", code, out)
	}
	if code, _ := readFile(t, base, "tok", filepath.Join(f.root, "public")); code != 400 {
		t.Fatalf("directory path: got %d, want 400", code)
	}
	bin := filepath.Join(f.root, "public", "bin.dat")
	_ = os.WriteFile(bin, []byte{0xff, 0xfe, 0x41, 0x00}, 0o644)
	if code, out := readFile(t, base, "tok", bin); code != 415 ||
		errCode(out) != "dir_read_not_text" {
		t.Fatalf("non-text: got %d %v", code, out)
	}
	big := filepath.Join(f.root, "public", "big.md")
	_ = os.WriteFile(big, bytes.Repeat([]byte("a"), (1<<20)+1), 0o644)
	if code, out := readFile(t, base, "tok", big); code != 413 ||
		errCode(out) != "dir_read_too_large" {
		t.Fatalf("oversized: got %d %v", code, out)
	}
	// A symlink inside a public directory pointing at a secret
	// file is judged as the secret file, not as the public link.
	link := filepath.Join(f.root, "public", "innocent.md")
	if err := os.Symlink(f.files["secret"], link); err == nil {
		if code, out := readFile(t, base, "tok", link); code != 403 ||
			errCode(out) != "dir_read_denied" {
			t.Fatalf("symlink escape: got %d %v, want 403 dir_read_denied", code, out)
		}
	}
	// Counters on /status reflect the decisions.
	st := sidecarStatus(t, base)
	if st.Counters.DirReads < 5 || st.Counters.DirDenied < 2 || st.Counters.DirSummaries < 1 {
		t.Fatalf("status counters: %+v", st.Counters)
	}

	// Managed tier: confidential reads raw, secret is summary-only.
	_, mbase, _ := startDirSidecar(t, f, "managed")
	if code, out := readFile(t, mbase, "tok", f.files["confidential"]); code != 200 ||
		out["decision"] != "allow" || !strings.Contains(out["content"].(string), "裁员名单") {
		t.Fatalf("confidential managed: got %d %v", code, out)
	}
	if code, out := readFile(t, mbase, "tok", f.files["secret"]); code != 200 ||
		out["decision"] != "summary" {
		t.Fatalf("secret managed: got %d %v, want summary", code, out)
	}
}

func TestFileReadHeartbeatBackfillAndTier(t *testing.T) {
	f := setupDirs(t)
	gw := &fakeGateway{policyDirs: f.dirs, heartbeatTier: "managed"}
	srv, s := startSidecarServer(t, gw, sidecar.Config{
		AgentTier:             "byoa",
		Directories:           f.bindings,
		HeartbeatIntervalSecs: 1,
	})
	srv.StartBackground()
	// A chat request notes the token; the next heartbeat carries
	// the server-authoritative tier (managed) back.
	if code, _ := postChat(t, s.URL, "tok", "mock-eco", "hello"); code != 200 {
		t.Fatalf("setup chat: got %d", code)
	}
	waitFor(t, "policy refresh", func() bool {
		return sidecarStatus(t, s.URL).PolicySource == "gateway"
	})
	waitFor(t, "tier from heartbeat", func() bool {
		return sidecarStatus(t, s.URL).Tier == "managed"
	})
	// The tier now follows the server: a confidential read that
	// BYOA would only summarise now returns raw content.
	if code, out := readFile(t, s.URL, "tok", f.files["confidential"]); code != 200 ||
		out["decision"] != "allow" {
		t.Fatalf("tier adoption: got %d %v, want allow after managed heartbeat", code, out)
	}
	// A summary-only read for the backfill too.
	readFile(t, s.URL, "tok", f.files["secret"])
	waitFor(t, "heartbeat with dir reads", func() bool {
		gw.mu.Lock()
		defer gw.mu.Unlock()
		for _, h := range gw.heartbeats {
			if strings.Contains(h, "dir_reads") {
				return true
			}
		}
		return false
	})
	gw.mu.Lock()
	var found string
	for _, h := range gw.heartbeats {
		if strings.Contains(h, "dir_reads") {
			found = h
		}
	}
	gw.mu.Unlock()
	var hb struct {
		DirReads []terminal.DirReadEvent `json:"dir_reads"`
	}
	if err := json.Unmarshal([]byte(found), &hb); err != nil || len(hb.DirReads) == 0 {
		t.Fatalf("heartbeat dir reads: %q / %v", found, err)
	}
	for _, e := range hb.DirReads {
		// Directory only — the file name must never appear in the
		// heartbeat body.
		if strings.Contains(found, "plan.md") || strings.Contains(found, "vault.md") ||
			strings.Contains(found, "裁员名单") {
			t.Fatalf("heartbeat must not carry file names or content: %q", found)
		}
		if e.Dir == "" || e.Level == "" || e.Decision == "" {
			t.Fatalf("incomplete dir read event: %+v", e)
		}
	}
	// The confidential allow read is in the backfill as a
	// registered confidential allow.
	seen := false
	for _, e := range hb.DirReads {
		if e.Level == "confidential" && e.Decision == "allow" && e.Registered &&
			e.Dir == filepath.Join(f.root, "confidential") {
			seen = true
		}
	}
	if !seen {
		t.Fatalf("want a registered confidential allow in the backfill: %+v", hb.DirReads)
	}
}

// buildTestDocx assembles a minimal .docx (same shape as the
// folderkb test fixture): paragraphs with optional Heading1/2
// styles.
func buildTestDocx(t *testing.T, paras []struct {
	style, text string
}) []byte {
	t.Helper()
	var body strings.Builder
	for _, p := range paras {
		body.WriteString("<w:p>")
		if p.style != "" {
			body.WriteString(`<w:pPr><w:pStyle w:val="` + p.style + `"/></w:pPr>`)
		}
		body.WriteString("<w:r><w:t>" + strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(p.text) + "</w:t></w:r></w:p>")
	}
	xmlDoc := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>` +
		body.String() + `</w:body></w:document>`
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("word/document.xml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(xmlDoc)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// buildTestPDF assembles a minimal 2-page PDF (same shape as the
// folderkb test fixture): page 1 uncompressed, page 2
// Flate-compressed.
func buildTestPDF(t *testing.T) []byte {
	t.Helper()
	page1 := "BT /F1 12 Tf 72 720 Td (供应商准入要求) Tj ET\nBT 72 700 Td (供应商须提供营业执照与质量体系证书。) Tj ET"
	var comp bytes.Buffer
	zw := zlib.NewWriter(&comp)
	if _, err := zw.Write([]byte("BT /F1 12 Tf 72 720 Td (准入流程) Tj ET\nBT 72 700 Td (初审通过后进入现场审核环节。) Tj ET")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	page2 := comp.Bytes()
	var buf bytes.Buffer
	buf.WriteString("%PDF-1.4\n")
	buf.WriteString("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
	buf.WriteString("2 0 obj\n<< /Type /Pages /Kids [3 0 R 5 0 R] /Count 2 >>\nendobj\n")
	buf.WriteString("3 0 obj\n<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>\nendobj\n")
	fmt.Fprintf(&buf, "4 0 obj\n<< /Length %d >>\nstream\n%s\nendstream\nendobj\n", len(page1), page1)
	buf.WriteString("5 0 obj\n<< /Type /Page /Parent 2 0 R /Contents 6 0 R >>\nendobj\n")
	fmt.Fprintf(&buf, "6 0 obj\n<< /Length %d /Filter /FlateDecode >>\nstream\n", len(page2))
	buf.Write(page2)
	buf.WriteString("\nendstream\nendobj\n")
	buf.WriteString("trailer\n<< /Root 1 0 R >>\n%%EOF\n")
	return buf.Bytes()
}

func refOf(t *testing.T, out map[string]any) (string, int) {
	t.Helper()
	ref, ok := out["ref"].(map[string]any)
	if !ok {
		t.Fatalf("response has no ref object: %v", out)
	}
	sec, _ := ref["section"].(string)
	page, _ := ref["page"].(float64)
	return sec, int(page)
}

// TestFileReadFormats covers the F42 slice 2 formats: .docx/.pdf
// are read through the F18 extractors (allow returns extracted
// text, summary returns an extractive summary plus a section +
// page citation), and extraction failures stay unreadable.
func TestFileReadFormats(t *testing.T) {
	f := setupDirs(t)
	writeBin := func(dir, name string, b []byte) string {
		t.Helper()
		p := filepath.Join(f.root, dir, name)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// Confidential .docx: long on purpose, so the summary-only
	// answer keeps the head and drops the sensitive tail.
	var paras []struct{ style, text string }
	paras = append(paras, struct{ style, text string }{"Heading1", "机密计划概要"})
	paras = append(paras, struct{ style, text string }{"", "本计划概述星河精密下一年度安排。"})
	for i := 0; i < 120; i++ {
		paras = append(paras, struct{ style, text string }{"", "本行是填充内容，用于把摘要推过截断点。"})
	}
	paras = append(paras, struct{ style, text string }{"", "裁员名单：张三、李四。"})
	confDocx := writeBin("confidential", "plan.docx", buildTestDocx(t, paras))
	intDocx := writeBin("internal", "guide.docx", buildTestDocx(t, []struct {
		style, text string
	}{{"Heading1", "内部指南"}, {"", "内部操作指南：请按流程执行。"}}))
	confPDF := writeBin("confidential", "supplier.pdf", buildTestPDF(t))
	confMD := filepath.Join(f.root, "confidential", "background.md")
	if err := os.WriteFile(confMD, []byte("## 背景\n\n星河精密成立于 2018 年。\n\n## 现状\n\n现有三条产线。\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bannedDocx := writeBin("confidential", "banned.docx", buildTestDocx(t, []struct {
		style, text string
	}{{"", "这行包含违禁词，请拦截。"}}))
	corruptDocx := writeBin("public", "corrupt.docx", []byte("not a zip"))
	binXlsx := writeBin("public", "data.xlsx", []byte{0xff, 0xfe, 0x41, 0x00})

	_, base, _ := startDirSidecar(t, f, "byoa")

	// Confidential .docx for BYOA: summary only, with a citation
	// to the section the excerpt opens in; the tail stays out.
	if code, out := readFile(t, base, "tok", confDocx); code != 200 ||
		out["decision"] != "summary" {
		t.Fatalf("confidential docx BYOA: got %d %v", code, out)
	} else {
		sum, _ := out["summary"].(string)
		if _, hasContent := out["content"]; hasContent {
			t.Fatalf("summary must not carry raw content: %v", out)
		}
		if !strings.Contains(sum, "本计划概述星河精密下一年度安排") ||
			strings.Contains(sum, "裁员名单") {
			t.Fatalf("docx summary must keep the head and drop the tail: %q", sum)
		}
		// The document has no headings after its title, and it
		// spans several pseudo-pages: heading-less multi-page
		// documents cite their per-page section, so the excerpt
		// opens at "第 1 页".
		if sec, pg := refOf(t, out); sec != "第 1 页" || pg != 1 {
			t.Fatalf("docx ref = %q p%d, want 第 1 页 p1", sec, pg)
		}
	}
	// Confidential .pdf for BYOA: summary with a page-precise
	// citation (heading-less documents cite per-page sections).
	if code, out := readFile(t, base, "tok", confPDF); code != 200 ||
		out["decision"] != "summary" {
		t.Fatalf("confidential pdf BYOA: got %d %v", code, out)
	} else {
		sum, _ := out["summary"].(string)
		if !strings.Contains(sum, "供应商准入要求") {
			t.Fatalf("pdf summary = %q", sum)
		}
		if sec, pg := refOf(t, out); sec != "第 1 页" || pg != 1 {
			t.Fatalf("pdf ref = %q p%d, want 第 1 页 p1", sec, pg)
		}
	}
	// Confidential .md for BYOA: summary from the extracted text,
	// cited at the section it opens in.
	if code, out := readFile(t, base, "tok", confMD); code != 200 ||
		out["decision"] != "summary" {
		t.Fatalf("confidential md BYOA: got %d %v", code, out)
	} else {
		sum, _ := out["summary"].(string)
		if !strings.Contains(sum, "星河精密成立于 2018 年") {
			t.Fatalf("md summary = %q", sum)
		}
		if sec, pg := refOf(t, out); sec != "背景" || pg != 1 {
			t.Fatalf("md ref = %q p%d, want 背景 p1", sec, pg)
		}
	}
	// A banned word inside a .docx blocks the read — DLP scans
	// extracted text exactly like raw text.
	if code, out := readFile(t, base, "tok", bannedDocx); code != 403 ||
		errCode(out) != "dir_read_blocked" {
		t.Fatalf("banned docx: got %d %v, want 403 dir_read_blocked", code, out)
	}
	// A corrupt .docx and a binary .xlsx stay unreadable.
	if code, out := readFile(t, base, "tok", corruptDocx); code != 415 ||
		errCode(out) != "dir_read_not_text" {
		t.Fatalf("corrupt docx: got %d %v, want 415 dir_read_not_text", code, out)
	}
	if code, out := readFile(t, base, "tok", binXlsx); code != 415 ||
		errCode(out) != "dir_read_not_text" {
		t.Fatalf("binary xlsx: got %d %v, want 415 dir_read_not_text", code, out)
	}

	// Managed tier: an internal .docx reads raw (extracted text,
	// flagged as such), including the tail a summary would drop.
	_, mbase, _ := startDirSidecar(t, f, "managed")
	if code, out := readFile(t, mbase, "tok", intDocx); code != 200 ||
		out["decision"] != "allow" || out["extracted"] != true ||
		!strings.Contains(out["content"].(string), "内部操作指南") {
		t.Fatalf("internal docx managed: got %d %v", code, out)
	}
	if code, out := readFile(t, mbase, "tok", confDocx); code != 200 ||
		out["decision"] != "allow" || out["extracted"] != true ||
		!strings.Contains(out["content"].(string), "裁员名单") {
		t.Fatalf("confidential docx managed: got %d %v", code, out)
	}
}
