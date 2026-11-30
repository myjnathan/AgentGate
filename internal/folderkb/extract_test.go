package folderkb_test

import (
	"strings"
	"testing"

	"github.com/myjnathan/agentgate/internal/folderkb"
)

// TestExtract is the standalone entry point to the F18 extractors
// (backlog F42, slice 2): plain text plus the section + page the
// text opens in, for callers that need text without indexing.
func TestExtract(t *testing.T) {
	// Markdown with an H1 title and a preface before the first
	// heading: the text opens in the preface, so the reference
	// is the document title, page 1.
	text, section, page, err := folderkb.Extract("制度.md", []byte(mdDoc))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "本制度适用于星河精密全体员工") ||
		!strings.Contains(text, "员工请假须提前在系统提交申请") {
		t.Fatalf("md text = %q", text)
	}
	if strings.Contains(text, "请假流程") {
		t.Fatalf("md text must not carry heading titles: %q", text)
	}
	if section != "考勤与请假制度" || page != 1 {
		t.Fatalf("md ref = %q p%d, want 考勤与请假制度 p1", section, page)
	}

	// Markdown that opens directly in a heading section: the
	// reference names that section.
	text, section, page, err = folderkb.Extract("背景.md",
		[]byte("## 背景\n\n星河精密成立于 2018 年。\n\n## 现状\n\n现有三条产线。\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "星河精密成立于 2018 年") {
		t.Fatalf("md text = %q", text)
	}
	if section != "背景" || page != 1 {
		t.Fatalf("md ref = %q p%d, want 背景 p1", section, page)
	}

	// .docx: headings become sections, body text is extracted.
	docx := buildDocx(t, []struct {
		style, text string
		breakBefore bool
	}{
		{"Heading1", "办公用品领用流程", false},
		{"", "领用办公用品须登记用途与数量。", false},
		{"Heading2", "耗材申领", false},
		{"", "打印纸与硒鼓按月集中申领。", true},
	})
	text, section, page, err = folderkb.Extract("流程.docx", docx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "领用办公用品须登记用途与数量") ||
		!strings.Contains(text, "打印纸与硒鼓按月集中申领") {
		t.Fatalf("docx text = %q", text)
	}
	if section != "办公用品领用流程" || page != 1 {
		t.Fatalf("docx ref = %q p%d, want 办公用品领用流程 p1", section, page)
	}

	// .pdf: heading-less, two real pages — the reference is the
	// per-page section, so the citation stays page-precise.
	text, section, page, err = folderkb.Extract("供应商准入要求.pdf", buildPDF(t))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "供应商准入要求") ||
		!strings.Contains(text, "营业执照") ||
		!strings.Contains(text, "现场审核") {
		t.Fatalf("pdf text = %q", text)
	}
	if section != "第 1 页" || page != 1 {
		t.Fatalf("pdf ref = %q p%d, want 第 1 页 p1", section, page)
	}

	// Unsupported and corrupt inputs fail instead of yielding
	// empty text that a caller might serve as a real answer.
	if _, _, _, err := folderkb.Extract("表.xlsx", []byte("PK\x03\x04")); err == nil {
		t.Fatal("xlsx: want error, got nil")
	}
	if _, _, _, err := folderkb.Extract("坏.docx", []byte("not a zip")); err == nil {
		t.Fatal("corrupt docx: want error, got nil")
	}

	// An empty document extracts to empty text, not an error.
	text, section, page, err = folderkb.Extract("空.md", []byte(""))
	if err != nil {
		t.Fatal(err)
	}
	if text != "" || section != "空" || page != 1 {
		t.Fatalf("empty md = %q %q p%d, want \"\" 空 p1", text, section, page)
	}
}
