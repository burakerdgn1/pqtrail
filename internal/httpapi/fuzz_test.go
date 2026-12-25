package httpapi

import (
	"encoding/json"
	"strings"
	"testing"
)

func FuzzApprovalProjectID(f *testing.F) {
	f.Add([]byte(`{"projectID":"p","kind":"action","reason":"because"}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(``))
	f.Add([]byte(`{"projectID":1}`))
	f.Add([]byte(`{"projectID":""}`))
	f.Add([]byte(`{"projectID":"p"}{"projectID":"q"}`))
	f.Add([]byte("null"))
	f.Add([]byte(`{"projectID":"p","projectid":"q"}`))
	f.Add([]byte(`{"projectID":"p","projectID":"q"}`))
	f.Add([]byte(`{"projectID":"p","project\u0049D":"q"}`))
	f.Add([]byte(`{"projectID":{"projectID":"p"}}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		req, err := decodeApprovalRequest(body)
		if err != nil {
			if req.ProjectID != "" {
				t.Fatalf("id %q with %v", req.ProjectID, err)
			}
			return
		}
		if req.ProjectID == "" {
			t.Fatal("empty id without error")
		}
		// An accepted body names its project once, whatever reads it.
		var members map[string]json.RawMessage
		if err := json.Unmarshal(body, &members); err != nil {
			t.Fatalf("accepted body is not an object: %v", err)
		}
		for name := range members {
			if name != "projectID" && strings.EqualFold(name, "projectID") {
				t.Fatalf("accepted a second spelling %q", name)
			}
		}
		var loose CreateApprovalRequest
		if err := json.Unmarshal(body, &loose); err != nil || loose.ProjectID != req.ProjectID {
			t.Fatalf("another reader sees project %q, the gate %q (%v)", loose.ProjectID, req.ProjectID, err)
		}
	})
}
