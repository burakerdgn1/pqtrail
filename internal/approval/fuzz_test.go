package approval

import (
	"testing"

	json "encoding/json/v2"
)

func FuzzParseRequest(f *testing.F) {
	st, err := NewRequest(goodRequest())
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte(st.Predicate))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := parseRequestPredicate(data)
		if err != nil {
			return
		}
		raw, err := json.Marshal(r, json.Deterministic(true))
		if err != nil {
			t.Fatalf("re-marshal: %v", err)
		}
		if _, err := parseRequestPredicate(raw); err != nil {
			t.Fatalf("re-parse: %v", err)
		}
	})
}
