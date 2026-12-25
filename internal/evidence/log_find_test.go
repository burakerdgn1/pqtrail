package evidence

import (
	"fmt"
	"sync"
	"testing"
)

// Entries are read bundle by bundle, 256 at a time.
func TestContainsAcrossBundles(t *testing.T) {
	lg := newTestEnv(t).log
	const n = 300
	index := make([]uint64, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			var err error
			if index[i], err = lg.Append(t.Context(), fmt.Appendf(nil, "entry %d", i)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	for i := range n {
		got, ok, err := lg.Contains(t.Context(), fmt.Appendf(nil, "entry %d", i))
		if err != nil || !ok || got != index[i] {
			t.Fatalf("entry %d: index %d, %t, %v; want %d", i, got, ok, err, index[i])
		}
	}
	if _, ok, err := lg.Contains(t.Context(), []byte("entry 300")); ok || err != nil {
		t.Errorf("an entry that was never logged: %t, %v", ok, err)
	}
}
