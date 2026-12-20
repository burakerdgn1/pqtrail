package httpapi

import "testing"

func FuzzApprovalProjectID(f *testing.F) {
	f.Add([]byte(`{"projectID":"p","kind":"action","reason":"because"}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(``))
	f.Add([]byte(`{"projectID":1}`))
	f.Add([]byte(`{"projectID":""}`))
	f.Add([]byte(`{"projectID":"p"}{"projectID":"q"}`))
	f.Add([]byte("null"))
	f.Fuzz(func(t *testing.T, body []byte) {
		id, err := approvalProjectID(body)
		if err != nil {
			if id != "" {
				t.Fatalf("id %q with %v", id, err)
			}
			return
		}
		if id == "" {
			t.Fatal("empty id without error")
		}
	})
}
