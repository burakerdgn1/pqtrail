package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The issue form asks the ten questions of docs/trial-feedback.md, word for
// word, and none is required. It asks for no personal data and sends security
// reports to SECURITY.md.
func TestTrialFeedbackFormMatchesTheQuestions(t *testing.T) {
	root := repoRoot(t)
	md, err := os.ReadFile(filepath.Join(root, "docs", "trial-feedback.md"))
	if err != nil {
		t.Fatal(err)
	}
	form, err := os.ReadFile(filepath.Join(root, ".github", "ISSUE_TEMPLATE", "trial-feedback.yml"))
	if err != nil {
		t.Fatal(err)
	}
	questions := regexp.MustCompile(`(?m)^\*\*(\d+)\. ([^*]+?)\.\*\* (.+)$`).FindAllStringSubmatch(string(md), -1)
	if len(questions) != 10 {
		t.Fatalf("%d questions in docs/trial-feedback.md, want 10", len(questions))
	}
	text := string(form)
	for _, q := range questions {
		label := "      label: '" + q[1] + ". " + q[2] + "'\n"
		description := "      description: '" + q[3] + "'\n"
		if !strings.Contains(text, label+description) {
			t.Errorf("the form does not ask question %s as written: %s %s", q[1], q[2], q[3])
		}
	}
	if got := strings.Count(text, "type: textarea"); got != len(questions) {
		t.Errorf("%d text areas, want %d", got, len(questions))
	}
	if strings.Contains(text, "required: true") {
		t.Error("a field is required")
	}
	for _, want := range []string{"SECURITY.md", "no names, e-mail addresses or employer", "Repository and file names are optional"} {
		if !strings.Contains(text, want) {
			t.Errorf("the form does not say %q", want)
		}
	}
	for _, field := range []string{"id: name", "id: email", "id: employer", "id: repository"} {
		if strings.Contains(text, field) {
			t.Errorf("the form has a field %q", field)
		}
	}
}
