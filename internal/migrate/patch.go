package migrate

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"pqtrail/internal/approval"
)

// FilePatch is one file changed by a unified diff.
type FilePatch struct {
	Path    string
	OldText string
	NewText string
	Create  bool
	hunks   []parsedHunk
}

type parsedHunk struct {
	oldStart int
	oldCount int
	lines    []hunkLine
}

type hunkLine struct {
	kind byte
	text string
}

// ParsePatch reads a unified diff. It never panics on untrusted input.
func ParsePatch(patch []byte) ([]FilePatch, error) {
	if len(patch) == 0 {
		return nil, fmt.Errorf("%w: empty patch", ErrPatch)
	}
	if len(patch) > maxPatchBytes {
		return nil, fmt.Errorf("%w: patch too large", ErrPatch)
	}
	text := string(patch)
	if strings.Contains(text, "\x00") {
		return nil, fmt.Errorf("%w: NUL in patch", ErrPatch)
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var out []FilePatch
	i := 0
	for i < len(lines) {
		line := lines[i]
		if line == "" {
			i++
			continue
		}
		if !strings.HasPrefix(line, "diff --git ") && !strings.HasPrefix(line, "--- ") {
			return nil, fmt.Errorf("%w: unexpected line %q", ErrPatch, trimForErr(line))
		}
		var oldPath, newPath string
		if strings.HasPrefix(line, "diff --git ") {
			fields := strings.Fields(line)
			if len(fields) != 4 {
				return nil, fmt.Errorf("%w: diff header", ErrPatch)
			}
			i++
			for i < len(lines) && gitDiffMeta(lines[i]) {
				i++
			}
		}
		if i >= len(lines) || !strings.HasPrefix(lines[i], "--- ") {
			return nil, fmt.Errorf("%w: missing ---", ErrPatch)
		}
		oldPath = patchPath(strings.TrimPrefix(lines[i], "--- "))
		i++
		if i >= len(lines) || !strings.HasPrefix(lines[i], "+++ ") {
			return nil, fmt.Errorf("%w: missing +++", ErrPatch)
		}
		newPath = patchPath(strings.TrimPrefix(lines[i], "+++ "))
		i++
		path := newPath
		if path == "/dev/null" {
			path = oldPath
		}
		if _, err := cleanRel(path); err != nil {
			return nil, err
		}
		if oldPath != "/dev/null" {
			if _, err := cleanRel(oldPath); err != nil {
				return nil, err
			}
		}
		var hunks []string
		for i < len(lines) && !strings.HasPrefix(lines[i], "diff --git ") && !strings.HasPrefix(lines[i], "--- ") {
			hunks = append(hunks, lines[i])
			i++
		}
		fp, err := applyHunks(path, oldPath == "/dev/null", hunks)
		if err != nil {
			return nil, err
		}
		out = append(out, fp)
		if len(out) > 256 {
			return nil, fmt.Errorf("%w: too many files", ErrPatch)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: no files", ErrPatch)
	}
	return out, nil
}

func gitDiffMeta(line string) bool {
	switch {
	case strings.HasPrefix(line, "index "),
		strings.HasPrefix(line, "new file mode "),
		strings.HasPrefix(line, "deleted file mode "),
		strings.HasPrefix(line, "old mode "),
		strings.HasPrefix(line, "new mode "),
		strings.HasPrefix(line, "similarity index "),
		strings.HasPrefix(line, "rename from "),
		strings.HasPrefix(line, "rename to "):
		return true
	default:
		return false
	}
}

func patchPath(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\t'); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimPrefix(s, "a/")
	s = strings.TrimPrefix(s, "b/")
	return s
}

func applyHunks(path string, create bool, lines []string) (FilePatch, error) {
	var oldBuf, newBuf bytes.Buffer
	var hunks []parsedHunk
	var cur *parsedHunk
	sawHunk := false
	flush := func() {
		if cur != nil {
			hunks = append(hunks, *cur)
			cur = nil
		}
	}
	for _, line := range lines {
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "@@") {
			flush()
			h, err := parseHunkHeader(line)
			if err != nil {
				return FilePatch{}, err
			}
			cur = &h
			sawHunk = true
			continue
		}
		if !sawHunk || cur == nil {
			return FilePatch{}, fmt.Errorf("%w: missing hunk", ErrPatch)
		}
		if strings.HasPrefix(line, "\\") {
			continue
		}
		if len(line) == 0 {
			return FilePatch{}, fmt.Errorf("%w: empty hunk line", ErrPatch)
		}
		body := line[1:]
		switch line[0] {
		case ' ':
			oldBuf.WriteString(body)
			oldBuf.WriteByte('\n')
			newBuf.WriteString(body)
			newBuf.WriteByte('\n')
			cur.lines = append(cur.lines, hunkLine{kind: ' ', text: body})
		case '-':
			oldBuf.WriteString(body)
			oldBuf.WriteByte('\n')
			cur.lines = append(cur.lines, hunkLine{kind: '-', text: body})
		case '+':
			newBuf.WriteString(body)
			newBuf.WriteByte('\n')
			cur.lines = append(cur.lines, hunkLine{kind: '+', text: body})
		default:
			return FilePatch{}, fmt.Errorf("%w: hunk line %q", ErrPatch, trimForErr(line))
		}
	}
	flush()
	if !sawHunk {
		return FilePatch{}, fmt.Errorf("%w: no hunk for %s", ErrPatch, path)
	}
	return FilePatch{Path: path, OldText: oldBuf.String(), NewText: newBuf.String(), Create: create, hunks: hunks}, nil
}

func parseHunkHeader(line string) (parsedHunk, error) {
	fields := strings.Fields(line)
	if len(fields) < 3 || fields[0] != "@@" {
		return parsedHunk{}, fmt.Errorf("%w: hunk header", ErrPatch)
	}
	oldStart, oldCount, err := parseHunkSpan(fields[1], '-')
	if err != nil {
		return parsedHunk{}, err
	}
	if _, _, err := parseHunkSpan(fields[2], '+'); err != nil {
		return parsedHunk{}, err
	}
	return parsedHunk{oldStart: oldStart, oldCount: oldCount}, nil
}

func parseHunkSpan(field string, sign byte) (int, int, error) {
	if field == "" || field[0] != sign {
		return 0, 0, fmt.Errorf("%w: hunk span", ErrPatch)
	}
	body := field[1:]
	startText, countText, hasCount := strings.Cut(body, ",")
	start, err := strconv.Atoi(startText)
	if err != nil || start < 0 {
		return 0, 0, fmt.Errorf("%w: hunk start", ErrPatch)
	}
	count := 1
	if hasCount {
		count, err = strconv.Atoi(countText)
		if err != nil || count < 0 {
			return 0, 0, fmt.Errorf("%w: hunk count", ErrPatch)
		}
	}
	return start, count, nil
}

// ApplyPatchText applies a parsed file patch to the current file text.
func ApplyPatchText(old string, fp FilePatch) (string, error) {
	return applyPatchToContent(old, fp)
}

func applyPatchToContent(old string, fp FilePatch) (string, error) {
	if fp.Create {
		old = ""
	}
	lines, trailingNL := splitFileLines(old)
	cursor := 0
	var out []string
	for _, h := range fp.hunks {
		start := h.oldStart
		if start > 0 {
			start--
		}
		if h.oldCount == 0 && h.oldStart == 0 {
			start = 0
		}
		if start < cursor || start > len(lines) || !hunkMatches(lines, start, h) {
			found, ok := findHunk(lines, cursor, h)
			if !ok {
				return "", fmt.Errorf("%w: %s does not match the patch context", ErrPatch, fp.Path)
			}
			start = found
		}
		out = append(out, lines[cursor:start]...)
		cursor = start
		for _, ln := range h.lines {
			switch ln.kind {
			case ' ', '-':
				if cursor >= len(lines) || lines[cursor] != ln.text {
					return "", fmt.Errorf("%w: %s does not match the patch context", ErrPatch, fp.Path)
				}
				if ln.kind == ' ' {
					out = append(out, ln.text)
				}
				cursor++
			case '+':
				out = append(out, ln.text)
			}
		}
	}
	out = append(out, lines[cursor:]...)
	return joinFileLines(out, trailingNL || fp.Create || old == ""), nil
}

func hunkOldLines(h parsedHunk) []string {
	var out []string
	for _, ln := range h.lines {
		if ln.kind == ' ' || ln.kind == '-' {
			out = append(out, ln.text)
		}
	}
	return out
}

func hunkMatches(lines []string, start int, h parsedHunk) bool {
	want := hunkOldLines(h)
	if start < 0 || start+len(want) > len(lines) {
		return false
	}
	for i, text := range want {
		if lines[start+i] != text {
			return false
		}
	}
	return true
}

func findHunk(lines []string, cursor int, h parsedHunk) (int, bool) {
	want := hunkOldLines(h)
	if len(want) == 0 {
		if cursor <= len(lines) {
			return cursor, true
		}
		return 0, false
	}
	found := -1
	for i := cursor; i+len(want) <= len(lines); i++ {
		if hunkMatches(lines, i, h) {
			if found >= 0 {
				return 0, false
			}
			found = i
		}
	}
	if found < 0 {
		return 0, false
	}
	return found, true
}

func splitFileLines(s string) ([]string, bool) {
	if s == "" {
		return nil, false
	}
	nl := strings.HasSuffix(s, "\n")
	body := s
	if nl {
		body = s[:len(s)-1]
	}
	if body == "" {
		return []string{""}, nl
	}
	return strings.Split(body, "\n"), nl
}

func joinFileLines(lines []string, trailingNL bool) string {
	if len(lines) == 0 {
		return ""
	}
	out := strings.Join(lines, "\n")
	if trailingNL {
		out += "\n"
	}
	return out
}

// ApplyGate decides whether this process may write patch into repo.
// A caller-supplied consumed status is not a gate.
type ApplyGate interface {
	AllowApply(repo string, patch []byte) error
}

type denyGate struct{}

func (denyGate) AllowApply(string, []byte) error {
	return fmt.Errorf("%w: no apply gate", approval.ErrNotConsumed)
}

// Apply writes patch into repo only when gate allows those exact patch bytes.
// All files are validated before any write. A later failure restores the tree.
// It does not merge or push.
func Apply(repo string, patch []byte, gate ApplyGate) error {
	if gate == nil {
		gate = denyGate{}
	}
	if err := gate.AllowApply(repo, patch); err != nil {
		return err
	}
	root, err := resolveRepo(repo)
	if err != nil {
		return err
	}
	files, err := ParsePatch(patch)
	if err != nil {
		return err
	}
	type staged struct {
		patch FilePatch
		prev  []byte
	}
	ready := make([]staged, 0, len(files))
	for _, f := range files {
		if _, err := joinRepo(root, f.Path); err != nil {
			return err
		}
		if looksSecret(f.NewText) {
			return fmt.Errorf("%w: patch writes secret material", ErrInvalid)
		}
		if f.Create {
			full := filepath.Join(root, filepath.FromSlash(f.Path))
			if _, err := os.Lstat(full); err == nil {
				return fmt.Errorf("%w: %s already exists", ErrInvalid, f.Path)
			} else if !os.IsNotExist(err) {
				return fmt.Errorf("%w: %s: %w", ErrInvalid, f.Path, err)
			}
			next, err := applyPatchToContent("", f)
			if err != nil {
				return err
			}
			f.NewText = next
			ready = append(ready, staged{patch: f})
			continue
		}
		cur, err := readRepoFile(root, f.Path)
		if err != nil {
			return fmt.Errorf("%w: %s: %w", ErrInvalid, f.Path, err)
		}
		next, err := applyPatchToContent(string(cur), f)
		if err != nil {
			return err
		}
		if looksSecret(next) {
			return fmt.Errorf("%w: patch writes secret material", ErrInvalid)
		}
		f.NewText = next
		ready = append(ready, staged{patch: f, prev: cur})
	}
	written := make([]staged, 0, len(ready))
	rollback := func() {
		for i := len(written) - 1; i >= 0; i-- {
			item := written[i]
			if item.patch.Create {
				_ = os.Remove(filepath.Join(root, filepath.FromSlash(item.patch.Path)))
				continue
			}
			_ = writeRepoFileAtomic(root, item.patch.Path, item.prev, false)
		}
	}
	for _, item := range ready {
		if err := writeRepoFileAtomic(root, item.patch.Path, []byte(item.patch.NewText), item.patch.Create); err != nil {
			rollback()
			return err
		}
		written = append(written, item)
	}
	if err := runRepoTests(root); err != nil {
		rollback()
		return err
	}
	return nil
}

func runRepoTests(root string) error {
	hasTest := false
	if err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info == nil || info.IsDir() {
			return nil
		}
		name := info.Name()
		if strings.HasSuffix(name, ".test.js") || strings.HasSuffix(name, ".test.ts") {
			hasTest = true
		}
		return nil
	}); err != nil {
		return fmt.Errorf("%w: walk tests: %w", ErrInvalid, err)
	}
	if !hasTest {
		return nil
	}
	cmd := exec.Command("node", "--test")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: tests failed: %s", ErrInvalid, trimForErr(string(out)))
	}
	return nil
}

func unifiedDiff(path, oldText, newText string) string {
	if oldText == newText {
		return ""
	}
	oldLines := splitKeep(oldText)
	newLines := splitKeep(newText)
	var b strings.Builder
	fmt.Fprintf(&b, "diff --git a/%s b/%s\n", path, path)
	if oldText == "" {
		fmt.Fprintf(&b, "--- /dev/null\n+++ b/%s\n", path)
	} else {
		fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n", path, path)
	}
	fmt.Fprintf(&b, "@@ -1,%d +1,%d @@\n", len(oldLines), len(newLines))
	for _, line := range oldLines {
		b.WriteByte('-')
		b.WriteString(line)
		b.WriteByte('\n')
	}
	for _, line := range newLines {
		b.WriteByte('+')
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

func splitKeep(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return []string{""}
	}
	return strings.Split(s, "\n")
}

func trimForErr(s string) string {
	if len(s) > 80 {
		return s[:80]
	}
	return s
}
