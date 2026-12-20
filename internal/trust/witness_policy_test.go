package trust

import "testing"

func TestWitnessPolicyEligibleSet(t *testing.T) {
	doc := &Document{TimeSources: []TimeSource{
		{Type: timeSourceType, VKey: "vk-a"},
		{Type: timeSourceType, VKey: "vk-b"},
	}}
	got := doc.WitnessPolicy()
	if got.Required != 1 || len(got.Eligible) != 2 || got.Eligible[0] != "vk-a" || got.Eligible[1] != "vk-b" {
		t.Fatalf("two sources: %+v", got)
	}

	zero := Document{}
	empty := zero.WitnessPolicy()
	if empty.Required != 1 || empty.Eligible != nil {
		t.Fatalf("zero timeSources: %+v", empty)
	}
	none := (*Document)(nil).WitnessPolicy()
	if none.Required != 1 || none.Eligible != nil {
		t.Fatalf("nil document: %+v", none)
	}
}
