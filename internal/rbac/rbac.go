// Package rbac is the F4-6 HTTP permission matrix.
//
// Roles do not imply each other: an admin binding does not authorize an
// approver, viewer, auditor, scanner, requester, or executor route.
// Authorize denies unless the method and pattern are in Routes and the
// caller's bindings satisfy that route's scope.
package rbac

// Role is a project-scoped permission. One role does not include another.
type Role string

const (
	RoleViewer    Role = "viewer"
	RoleAuditor   Role = "auditor"
	RoleScanner   Role = "scanner"
	RoleRequester Role = "requester"
	RoleApprover  Role = "approver"
	RoleExecutor  Role = "executor"
	RoleAdmin     Role = "admin"
)

// Binding assigns Role on ProjectID. ProjectID is ignored for ScopeAny.
type Binding struct {
	ProjectID string
	Role      Role
}

// Scope selects how Authorize reads projectID.
type Scope int

const (
	// ScopePublic allows the call with no bindings.
	ScopePublic Scope = iota
	// ScopeProject allows the call only when a binding has both the route
	// role and ProjectID equal to the request project.
	ScopeProject
	// ScopeAny allows the call when any binding has the route role.
	// projectID is ignored.
	ScopeAny
	// ScopeLookup uses the ScopeProject rule. The caller passes the project
	// it resolved from the resource id.
	ScopeLookup
)

// Route is one matrix entry. Method and Pattern are matched exactly.
// Alt is a second role that also satisfies the route. Empty means Role only.
// Roles still do not imply each other: Alt is an explicit second grant.
type Route struct {
	Method  string
	Pattern string
	Role    Role
	Alt     Role
	Scope   Scope
}

// Routes returns the permission matrix in contract order.
func Routes() []Route {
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

// Authorize reports whether bindings may call method and pattern for projectID.
// An unknown method or pattern is denied. A nil or empty binding list is
// allowed only for ScopePublic. An empty projectID is denied for ScopeProject
// and ScopeLookup, including when a binding itself has an empty ProjectID.
func Authorize(method, pattern, projectID string, bindings []Binding) bool {
	route, ok := findRoute(method, pattern)
	if !ok {
		return false
	}
	switch route.Scope {
	case ScopePublic:
		return true
	case ScopeAny:
		for _, b := range bindings {
			if roleSatisfies(route, b.Role) {
				return true
			}
		}
		return false
	case ScopeProject, ScopeLookup:
		if projectID == "" {
			return false
		}
		for _, b := range bindings {
			if b.ProjectID == projectID && roleSatisfies(route, b.Role) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func roleSatisfies(route Route, role Role) bool {
	return role == route.Role || (route.Alt != "" && role == route.Alt)
}

func findRoute(method, pattern string) (Route, bool) {
	for _, route := range Routes() {
		if route.Method == method && route.Pattern == pattern {
			return route, true
		}
	}
	return Route{}, false
}
