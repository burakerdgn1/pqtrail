package fingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"

	"pqtrail/internal/jcs"
)

// ContentHash is the sha256 of the rule-content document for ruleID.
//
// files maps bundle-relative paths to raw bytes. Only *.rego files other
// than *_test.rego, and *.json files, are used. When ruleID is produced by
// exactly one rule as a string literal, the hash covers that rule, the
// helpers it reaches through constant references (a same-package name, an
// import alias, or a data path that names one rule), and the constant data
// paths they read. A reference that names more than one rule, or a
// non-ground reference that could name a rule, covers every included file.
// A non-ground data reference that cannot name a rule includes the whole
// data document.
// When the id is missing, computed, or produced by more than one rule, the
// hash covers every included file. That fallback applies only to the id
// being hashed: a computed finding in another rule does not pull a
// string-literal id into it.
func ContentHash(files map[string][]byte, ruleID string) (string, error) {
	b, err := newBundle(files)
	if err != nil {
		return "", err
	}
	if len(b.producers[ruleID]) != 1 {
		return b.fallback()
	}
	acc, rules := b.closure(b.producers[ruleID][0])
	if acc.dynamic {
		return b.fallback()
	}
	return b.isolated(acc, rules)
}

type fileBytes struct {
	path string
	raw  []byte
}

type regoFile struct {
	path  string
	raw   []byte
	mod   *ast.Module
	rules []*ast.Rule
}

type ruleSite struct {
	file  *regoFile
	rule  *ast.Rule
	usage usage
}

type usage struct {
	ids     []string
	helpers []string // byName keys: package path, NUL, rule name
	paths   [][]string
	whole   bool
	dynamic bool
}

type bundle struct {
	included  []fileBytes
	jsonFiles []fileBytes
	sites     []*ruleSite
	producers map[string][]*ruleSite
	byName    map[string][]*ruleSite
	pkgs      map[string]bool
}

func includedName(name string) bool {
	if strings.HasSuffix(name, "_test.rego") {
		return false
	}
	return strings.HasSuffix(name, ".rego") || strings.HasSuffix(name, ".json")
}

func newBundle(files map[string][]byte) (*bundle, error) {
	names := make([]string, 0, len(files))
	for name := range files {
		if includedName(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	b := &bundle{
		producers: map[string][]*ruleSite{},
		byName:    map[string][]*ruleSite{},
		pkgs:      map[string]bool{},
	}
	for _, name := range names {
		raw := files[name]
		b.included = append(b.included, fileBytes{path: name, raw: raw})
		if strings.HasSuffix(name, ".json") {
			b.jsonFiles = append(b.jsonFiles, fileBytes{path: name, raw: raw})
			continue
		}
		mod, err := ast.ParseModuleWithOpts(name, string(raw), ast.ParserOptions{RegoVersion: ast.RegoV1})
		if err != nil {
			return nil, fmt.Errorf("fingerprint: %s: %w", name, err)
		}
		rf := &regoFile{path: name, raw: raw, mod: mod}
		if mod != nil {
			rf.rules = mod.Rules
			for _, r := range mod.Rules {
				r.Module = mod
			}
		}
		pkg := packageKey(mod)
		for _, r := range rf.rules {
			site := &ruleSite{file: rf, rule: r}
			b.sites = append(b.sites, site)
			if rule := ruleName(r); rule != "" && pkg != "" {
				b.pkgs[pkg] = true
				key := pkg + "\x00" + rule
				b.byName[key] = append(b.byName[key], site)
			}
		}
	}
	for _, site := range b.sites {
		site.usage = inspect(site.rule, b.resolver(site.file.mod))
		seen := map[string]struct{}{}
		for _, id := range site.usage.ids {
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			b.producers[id] = append(b.producers[id], site)
		}
	}
	return b, nil
}

func (b *bundle) closure(root *ruleSite) (usage, []*ruleSite) {
	seen := map[*ast.Rule]bool{}
	var rules []*ruleSite
	var acc usage
	queue := []*ruleSite{root}
	for len(queue) > 0 {
		site := queue[0]
		queue = queue[1:]
		if seen[site.rule] {
			continue
		}
		seen[site.rule] = true
		rules = append(rules, site)
		acc.whole = acc.whole || site.usage.whole
		acc.dynamic = acc.dynamic || site.usage.dynamic
		acc.paths = append(acc.paths, site.usage.paths...)
		for _, key := range site.usage.helpers {
			for _, helper := range b.byName[key] {
				if !seen[helper.rule] {
					queue = append(queue, helper)
				}
			}
		}
	}
	return acc, rules
}

func (b *bundle) fallback() (string, error) {
	files := make(map[string]string, len(b.included))
	for _, f := range b.included {
		sum := sha256.Sum256(f.raw)
		files[f.path] = hex.EncodeToString(sum[:])
	}
	return hashJCS(struct {
		Files map[string]string `json:"files"`
	}{Files: files})
}

type ruleJSON struct {
	File   string `json:"file"`
	Source string `json:"source"`
}

func (b *bundle) isolated(acc usage, rules []*ruleSite) (string, error) {
	type part struct {
		file string
		off  int
		text string
	}
	parts := make([]part, 0, len(rules))
	for _, site := range rules {
		text, off, err := site.file.sourceOf(site.rule)
		if err != nil {
			return "", err
		}
		parts = append(parts, part{file: site.file.path, off: off, text: text})
	}
	sort.Slice(parts, func(i, j int) bool {
		if parts[i].file != parts[j].file {
			return parts[i].file < parts[j].file
		}
		return parts[i].off < parts[j].off
	})
	body := make([]ruleJSON, len(parts))
	for i, p := range parts {
		body[i] = ruleJSON{File: p.file, Source: p.text}
	}
	doc, err := b.dataDocument()
	if err != nil {
		return "", err
	}
	var data any
	if acc.whole {
		data = doc
	} else {
		data = project(doc, acc.paths)
	}
	if data == nil {
		data = map[string]any{}
	}
	return hashJCS(struct {
		Data  any        `json:"data"`
		Rules []ruleJSON `json:"rules"`
	}{Data: data, Rules: body})
}

// sourceOf returns the rule body as the parser recorded it: from the rule's
// first token through its last token. Whitespace and comments that follow the
// body, up to the next rule, are not part of the rule.
func (f *regoFile) sourceOf(rule *ast.Rule) (string, int, error) {
	if rule == nil || rule.Location == nil {
		return "", 0, fmt.Errorf("fingerprint: %s: rule has no location", f.path)
	}
	start := rule.Location.Offset
	text := rule.Location.Text
	if len(text) == 0 {
		return "", 0, fmt.Errorf("fingerprint: %s: rule has no source text", f.path)
	}
	end := start + len(text)
	if start < 0 || end > len(f.raw) || string(f.raw[start:end]) != string(text) {
		return "", 0, fmt.Errorf("fingerprint: %s: rule source does not match the file", f.path)
	}
	return string(text), start, nil
}

func hashJCS(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	canon, err := jcs.Canonicalize(raw)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func packageKey(mod *ast.Module) string {
	if mod == nil || mod.Package == nil {
		return ""
	}
	key, ok := refKey(mod.Package.Path)
	if !ok {
		return ""
	}
	return key
}

func ruleName(rule *ast.Rule) string {
	if rule == nil || rule.Head == nil {
		return ""
	}
	if rule.Head.Name != "" {
		return string(rule.Head.Name)
	}
	ref := rule.Head.Reference
	if len(ref) == 0 || ref[len(ref)-1] == nil {
		return ""
	}
	switch v := ref[len(ref)-1].Value.(type) {
	case ast.Var:
		return string(v)
	case ast.String:
		return string(v)
	default:
		return ""
	}
}

type aliasBind struct {
	ref ast.Ref
	ok  bool
}

type resolver struct {
	pkg        string
	aliases    map[string]aliasBind
	isRule     func(pkg, name string) bool
	rulesUnder func(prefix string) bool
}

func (b *bundle) resolver(mod *ast.Module) *resolver {
	return &resolver{
		pkg:     packageKey(mod),
		aliases: importAliases(mod),
		isRule: func(pkg, name string) bool {
			return len(b.byName[pkg+"\x00"+name]) > 0
		},
		rulesUnder: b.rulesUnder,
	}
}

func (b *bundle) rulesUnder(prefix string) bool {
	for pkg := range b.pkgs {
		if pkg == prefix || strings.HasPrefix(pkg, prefix+".") {
			return true
		}
	}
	return false
}

func importAliases(mod *ast.Module) map[string]aliasBind {
	out := map[string]aliasBind{}
	if mod == nil {
		return out
	}
	for _, imp := range mod.Imports {
		if imp == nil || imp.Path == nil {
			continue
		}
		ref := termRef(imp.Path)
		if len(ref) == 0 || !ref.IsGround() {
			continue
		}
		alias := string(imp.Alias)
		if alias == "" {
			alias = termIdent(ref[len(ref)-1])
		}
		if alias == "" {
			continue
		}
		if _, dup := out[alias]; dup {
			out[alias] = aliasBind{}
			continue
		}
		out[alias] = aliasBind{ref: ref, ok: true}
	}
	return out
}

func termIdent(t *ast.Term) string {
	if t == nil {
		return ""
	}
	switch v := t.Value.(type) {
	case ast.Var:
		return string(v)
	case ast.String:
		return string(v)
	default:
		return ""
	}
}

// rewrite expands an import alias at the head of ref. The bool is true when
// the alias is ambiguous and the reference must not be treated as data.
func (r *resolver) rewrite(ref ast.Ref) (ast.Ref, bool) {
	if r == nil || len(ref) == 0 || ref[0] == nil {
		return ref, false
	}
	head, ok := ref[0].Value.(ast.Var)
	if !ok {
		return ref, false
	}
	bind, found := r.aliases[string(head)]
	if !found {
		return ref, false
	}
	if !bind.ok || len(bind.ref) == 0 {
		return nil, true
	}
	out := make(ast.Ref, 0, len(bind.ref)+len(ref)-1)
	out = append(out, bind.ref...)
	out = append(out, ref[1:]...)
	if len(out) > 0 && out[0] != nil {
		if v, ok := out[0].Value.(ast.Var); ok {
			if _, again := r.aliases[string(v)]; again {
				return nil, true
			}
		}
	}
	return out, false
}

// bindRule reports the byName key when ref names exactly one rule.
// n is the number of rules the ref could name.
func (r *resolver) bindRule(ref ast.Ref) (string, int) {
	if r == nil || r.isRule == nil || len(ref) < 2 || ref[0] == nil {
		return "", 0
	}
	if v, ok := ref[0].Value.(ast.Var); !ok || string(v) != "data" {
		return "", 0
	}
	var hits []string
	for i := 1; i < len(ref); i++ {
		name := termIdent(ref[i])
		if name == "" {
			break
		}
		pkg, ok := refKey(ref[:i])
		if !ok {
			break
		}
		if r.isRule(pkg, name) {
			hits = append(hits, pkg+"\x00"+name)
		}
	}
	if len(hits) == 1 {
		return hits[0], 1
	}
	return "", len(hits)
}

func (r *resolver) mayNameRule(ref ast.Ref) bool {
	if r == nil || r.rulesUnder == nil {
		return true
	}
	gp := ref.GroundPrefix()
	if len(gp) == 0 {
		return true
	}
	key, ok := refKey(gp)
	if !ok {
		return true
	}
	if r.pkg != "" && (key == r.pkg || strings.HasPrefix(r.pkg, key+".")) {
		return true
	}
	return r.rulesUnder(key)
}

func inspect(rule *ast.Rule, r *resolver) usage {
	var u usage
	vis := ast.NewGenericVisitor(func(x any) bool {
		switch n := x.(type) {
		case *ast.Expr:
			if terms, ok := n.Terms.([]*ast.Term); ok && len(terms) > 0 {
				u.noteCall(termRef(terms[0]), terms[1:], r)
			}
		case ast.Call:
			if len(n) > 0 {
				u.noteCall(termRef(n[0]), n[1:], r)
			}
		case ast.Ref:
			u.noteRef(n, r)
		}
		return false
	})
	// The head name is visited as a Var, not a Ref, so the rule does not
	// count as a use of every other rule with the same name.
	vis.Walk(rule)
	return u
}

func (u *usage) noteCall(op ast.Ref, args []*ast.Term, r *resolver) {
	op, bad := r.rewrite(op)
	if bad {
		u.dynamic = true
		return
	}
	if isFindingOp(op) && len(args) > 0 && args[0] != nil {
		if s, ok := args[0].Value.(ast.String); ok {
			u.ids = append(u.ids, string(s))
		}
	}
	if len(op) == 0 || isBuiltin(op) {
		return
	}
	u.noteRef(op, r)
}

func isFindingOp(ref ast.Ref) bool {
	if len(ref) == 0 || !ref.IsGround() || ref[len(ref)-1] == nil {
		return false
	}
	switch v := ref[len(ref)-1].Value.(type) {
	case ast.Var:
		return string(v) == "finding"
	case ast.String:
		return string(v) == "finding"
	default:
		return false
	}
}

func (u *usage) noteRef(ref ast.Ref, r *resolver) {
	if len(ref) == 0 || ref[0] == nil {
		return
	}
	ref, bad := r.rewrite(ref)
	if bad {
		u.dynamic = true
		return
	}
	if len(ref) == 0 || ref[0] == nil {
		return
	}
	head, ok := ref[0].Value.(ast.Var)
	if !ok {
		return
	}
	switch string(head) {
	case "input":
		return
	case "data":
		u.noteData(ref, r)
		return
	}
	if isBuiltin(ref) {
		return
	}
	gp := ref.GroundPrefix()
	if len(gp) == 0 || gp[0] == nil {
		return
	}
	v, ok := gp[0].Value.(ast.Var)
	if ok && r.isRule(r.pkg, string(v)) {
		u.helpers = append(u.helpers, r.pkg+"\x00"+string(v))
	}
}

func (u *usage) noteData(ref ast.Ref, r *resolver) {
	switch key, n := r.bindRule(ref); {
	case n == 1:
		u.helpers = append(u.helpers, key)
		return
	case n > 1:
		u.dynamic = true
		return
	}
	if !ref.IsGround() {
		if r.mayNameRule(ref) {
			u.dynamic = true
			return
		}
		u.whole = true
		return
	}
	if packageRoot(ref, r.pkg) || underPackage(ref, r.pkg) {
		u.dynamic = true
		return
	}
	segs, ok := stringSegments(ref[1:])
	if !ok || len(segs) == 0 {
		u.whole = true
		return
	}
	u.paths = append(u.paths, segs)
}

func packageRoot(ref ast.Ref, pkg string) bool {
	key, ok := refKey(ref)
	return ok && key == pkg
}

func underPackage(ref ast.Ref, pkg string) bool {
	key, ok := refKey(ref)
	return ok && pkg != "" && strings.HasPrefix(key, pkg+".")
}

func termRef(t *ast.Term) ast.Ref {
	if t == nil {
		return nil
	}
	switch v := t.Value.(type) {
	case ast.Ref:
		return v
	case ast.Var:
		return ast.Ref{t}
	default:
		return nil
	}
}

func refKey(ref ast.Ref) (string, bool) {
	if len(ref) == 0 {
		return "", false
	}
	var b strings.Builder
	for i, t := range ref {
		if t == nil {
			return "", false
		}
		var part string
		switch v := t.Value.(type) {
		case ast.Var:
			if i != 0 {
				return "", false
			}
			part = string(v)
		case ast.String:
			part = string(v)
		default:
			return "", false
		}
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(part)
	}
	return b.String(), true
}

func isBuiltin(ref ast.Ref) bool {
	key, ok := refKey(ref.GroundPrefix())
	if !ok {
		return false
	}
	_, ok = ast.BuiltinMap[key]
	return ok
}

func stringSegments(terms []*ast.Term) ([]string, bool) {
	out := make([]string, 0, len(terms))
	for _, t := range terms {
		if t == nil {
			return nil, false
		}
		s, ok := t.Value.(ast.String)
		if !ok {
			return nil, false
		}
		out = append(out, string(s))
	}
	return out, true
}

func (b *bundle) dataDocument() (any, error) {
	var doc any
	for _, f := range b.jsonFiles {
		var v any
		dec := json.NewDecoder(strings.NewReader(string(f.raw)))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			return nil, fmt.Errorf("fingerprint: %s: %w", f.path, err)
		}
		var extra any
		if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("fingerprint: %s: trailing data", f.path)
		}
		parts, err := jsonDataPath(f.path)
		if err != nil {
			return nil, err
		}
		doc, err = mergeData(doc, parts, v)
		if err != nil {
			return nil, fmt.Errorf("fingerprint: %s: %w", f.path, err)
		}
	}
	return doc, nil
}

func jsonDataPath(rel string) ([]string, error) {
	if strings.Contains(rel, `\`) || strings.HasPrefix(rel, "/") || strings.Contains(rel, "..") {
		return nil, fmt.Errorf("fingerprint: data path %q", rel)
	}
	name := strings.TrimSuffix(rel, ".json")
	if name == "data" {
		return nil, nil
	}
	parts := strings.Split(name, "/")
	if parts[len(parts)-1] == "data" {
		parts = parts[:len(parts)-1]
	}
	if len(parts) == 1 && parts[0] == "" {
		return nil, nil
	}
	return parts, nil
}

func mergeData(doc any, path []string, val any) (any, error) {
	if len(path) == 0 {
		return mergeValues(doc, val)
	}
	root, ok := doc.(map[string]any)
	if doc == nil {
		root = map[string]any{}
	} else if !ok {
		return nil, fmt.Errorf("data document is not an object")
	}
	cur := root
	for i, s := range path {
		if i == len(path)-1 {
			merged, err := mergeValues(cur[s], val)
			if err != nil {
				return nil, err
			}
			cur[s] = merged
			return root, nil
		}
		next, isObj := cur[s].(map[string]any)
		if !isObj {
			if _, exists := cur[s]; exists {
				return nil, fmt.Errorf("path %q is not an object", s)
			}
			next = map[string]any{}
			cur[s] = next
		}
		cur = next
	}
	return root, nil
}

func mergeValues(dst, src any) (any, error) {
	if dst == nil {
		return src, nil
	}
	dm, dok := dst.(map[string]any)
	sm, sok := src.(map[string]any)
	if dok && sok {
		for k, v := range sm {
			merged, err := mergeValues(dm[k], v)
			if err != nil {
				return nil, err
			}
			dm[k] = merged
		}
		return dm, nil
	}
	return nil, fmt.Errorf("conflicting data values")
}

func project(doc any, paths [][]string) any {
	paths = coverPaths(paths)
	root := map[string]any{}
	for _, p := range paths {
		if len(p) == 0 {
			if m, ok := doc.(map[string]any); ok {
				return m
			}
			if doc == nil {
				return map[string]any{}
			}
			return doc
		}
		val, ok := lookupPath(doc, p)
		if !ok {
			continue
		}
		insertPath(root, p, val)
	}
	return root
}

func coverPaths(paths [][]string) [][]string {
	var out [][]string
	seen := map[string]struct{}{}
	for _, p := range paths {
		drop := false
		for _, q := range paths {
			if len(q) < len(p) && pathPrefix(q, p) {
				drop = true
				break
			}
		}
		if drop {
			continue
		}
		key := strings.Join(p, "\x00")
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, p)
	}
	return out
}

func pathPrefix(prefix, path []string) bool {
	if len(prefix) > len(path) {
		return false
	}
	for i := range prefix {
		if prefix[i] != path[i] {
			return false
		}
	}
	return true
}

func lookupPath(doc any, path []string) (any, bool) {
	cur := doc
	for _, s := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = m[s]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

func insertPath(root map[string]any, path []string, val any) {
	cur := root
	for i, s := range path {
		if i == len(path)-1 {
			cur[s] = val
			return
		}
		next, ok := cur[s].(map[string]any)
		if !ok {
			next = map[string]any{}
			cur[s] = next
		}
		cur = next
	}
}
