package rbac

import "testing"

// contract is the permission matrix. Roles do not imply each other.
func contract() []Route {
	return []Route{
		{Method: "GET", Pattern: "/healthz", Scope: ScopePublic},
		{Method: "GET", Pattern: "/readyz", Scope: ScopePublic},
		{Method: "POST", Pattern: "/v1/projects", Role: RoleAdmin, Scope: ScopeAny},
		{Method: "GET", Pattern: "/v1/projects", Role: RoleViewer, Scope: ScopeAny},
		{Method: "POST", Pattern: "/v1/projects/{projectID}/scans", Role: RoleScanner, Scope: ScopeProject},
		{Method: "GET", Pattern: "/v1/projects/{projectID}/scans", Role: RoleViewer, Scope: ScopeProject},
		{Method: "GET", Pattern: "/v1/projects/{projectID}/assets", Role: RoleViewer, Scope: ScopeProject},
		{Method: "GET", Pattern: "/v1/projects/{projectID}/findings", Role: RoleViewer, Scope: ScopeProject},
		{Method: "GET", Pattern: "/v1/projects/{projectID}/history", Role: RoleViewer, Scope: ScopeProject},
		{Method: "POST", Pattern: "/v1/approval-requests", Role: RoleRequester, Scope: ScopeLookup},
		{Method: "POST", Pattern: "/v1/approval-requests/{requestID}/approvals", Role: RoleApprover, Scope: ScopeLookup},
		{Method: "POST", Pattern: "/v1/approvals/{approvalID}/consume", Role: RoleExecutor, Scope: ScopeLookup},
		{Method: "POST", Pattern: "/v1/approvals/{approvalID}/revocations", Role: RoleApprover, Scope: ScopeLookup},
		{Method: "GET", Pattern: "/v1/trust", Role: RoleViewer, Scope: ScopeAny},
		{Method: "POST", Pattern: "/v1/trust", Role: RoleApprover, Scope: ScopeAny},
		{Method: "GET", Pattern: "/v1/scans/{scanID}/evidence-package", Role: RoleViewer, Alt: RoleAuditor, Scope: ScopeLookup},
		{Method: "GET", Pattern: "/v1/log/{path...}", Role: RoleAuditor, Scope: ScopeAny},
	}
}

func roleAllowed(route Route, role Role) bool {
	return role == route.Role || (route.Alt != "" && role == route.Alt)
}

func TestRoutes(t *testing.T) {
	want := contract()
	got := Routes()
	if len(got) != len(want) {
		t.Fatalf("Routes() len = %d, want %d", len(got), len(want))
	}
	seen := make(map[string]struct{}, len(got))
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("Routes()[%d] = %+v, want %+v", i, got[i], want[i])
		}
		key := got[i].Method + " " + got[i].Pattern
		if _, ok := seen[key]; ok {
			t.Errorf("duplicate method+pattern %s", key)
		}
		seen[key] = struct{}{}
	}
}

func TestAuthorize(t *testing.T) {
	const (
		match     = "proj-match"
		other     = "proj-other"
		unrelated = "proj-unrelated"
	)
	roles := []Role{
		RoleViewer,
		RoleAuditor,
		RoleScanner,
		RoleRequester,
		RoleApprover,
		RoleExecutor,
		RoleAdmin,
	}

	type row struct {
		name      string
		method    string
		pattern   string
		projectID string
		bindings  []Binding
		want      bool
	}
	var rows []row
	add := func(route Route, who, projectID string, bindings []Binding, want bool) {
		rows = append(rows, row{
			name:      route.Method + " " + route.Pattern + " " + who,
			method:    route.Method,
			pattern:   route.Pattern,
			projectID: projectID,
			bindings:  bindings,
			want:      want,
		})
	}

	for _, route := range Routes() {
		switch route.Scope {
		case ScopePublic:
			add(route, "anonymous", "", nil, true)
			add(route, "empty", match, []Binding{}, true)
			for _, role := range roles {
				add(route, string(role), match, []Binding{{ProjectID: match, Role: role}}, true)
			}
		case ScopeAny:
			add(route, "anonymous", match, nil, false)
			add(route, "empty", "", []Binding{}, false)
			for _, role := range roles {
				bound := []Binding{{ProjectID: unrelated, Role: role}}
				want := roleAllowed(route, role)
				add(route, string(role)+"/unrelated", match, bound, want)
				add(route, string(role)+"/unrelated/empty-project", "", bound, want)
			}
			// A binding with an empty project still counts: projectID is ignored.
			add(route, string(route.Role)+"/empty-binding-project", "ignored",
				[]Binding{{ProjectID: "", Role: route.Role}}, true)
			// admin does not grant a non-admin route; a later matching binding does.
			if route.Role != RoleAdmin {
				add(route, "admin-then-role", match, []Binding{
					{ProjectID: unrelated, Role: RoleAdmin},
					{ProjectID: unrelated, Role: route.Role},
				}, true)
			}
		case ScopeProject, ScopeLookup:
			projects := []struct {
				label string
				id    string
			}{
				{label: "match", id: match},
				{label: "other", id: other},
				{label: "empty-project", id: ""},
			}
			for _, pid := range projects {
				add(route, "anonymous/"+pid.label, pid.id, nil, false)
				add(route, "empty/"+pid.label, pid.id, []Binding{}, false)
				for _, role := range roles {
					want := pid.id == match && roleAllowed(route, role)
					add(route, string(role)+"/"+pid.label, pid.id,
						[]Binding{{ProjectID: match, Role: role}}, want)
					// A binding on proj-other allows only a request for that project.
					add(route, string(role)+"/bound-elsewhere/"+pid.label, pid.id,
						[]Binding{{ProjectID: other, Role: role}},
						pid.id == other && roleAllowed(route, role))
				}
			}
			// Empty projectID stays denied even when a binding's project is empty.
			add(route, string(route.Role)+"/empty-binding-and-project", "",
				[]Binding{{ProjectID: "", Role: route.Role}}, false)
			add(route, "admin-then-role", match, []Binding{
				{ProjectID: match, Role: RoleAdmin},
				{ProjectID: match, Role: route.Role},
			}, true)
		default:
			t.Fatalf("route %s %s has unknown scope %d", route.Method, route.Pattern, route.Scope)
		}
	}

	rows = append(rows,
		row{
			name:      "unknown pattern",
			method:    "GET",
			pattern:   "/v1/not-a-route",
			projectID: match,
			bindings:  []Binding{{ProjectID: match, Role: RoleAdmin}},
			want:      false,
		},
		row{
			name:      "unknown method",
			method:    "DELETE",
			pattern:   "/healthz",
			projectID: match,
			bindings:  []Binding{{ProjectID: match, Role: RoleAdmin}},
			want:      false,
		},
		row{
			name:     "pattern not exact",
			method:   "GET",
			pattern:  "/healthz/",
			bindings: nil,
			want:     false,
		},
	)

	for _, tt := range rows {
		t.Run(tt.name, func(t *testing.T) {
			got := Authorize(tt.method, tt.pattern, tt.projectID, tt.bindings)
			if got != tt.want {
				t.Fatalf("Authorize(%q, %q, %q) = %v, want %v (bindings %+v)",
					tt.method, tt.pattern, tt.projectID, got, tt.want, tt.bindings)
			}
		})
	}
}
