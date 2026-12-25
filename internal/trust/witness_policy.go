package trust

// WitnessPolicy is the evidence-time rule for this document.
// Required is 1. Eligible is every timeSources vkey, in file order.
// No single vkey is mandatory by itself. A checkpoint is acceptable when
// at least Required eligible witnesses cosign it. A signature from a vkey
// outside Eligible is not eligible. ADR 0010: no quorum. Migrate apply is
// stricter and asks every one of them.
type WitnessPolicy struct {
	Required int
	Eligible []string
}

// WitnessPolicy returns the evidence-time rule for d.
// A nil document or a document with no time sources has Required 1 and
// no eligible witness.
func (d *Document) WitnessPolicy() WitnessPolicy {
	if d == nil || len(d.TimeSources) == 0 {
		return WitnessPolicy{Required: 1}
	}
	eligible := make([]string, len(d.TimeSources))
	for i, src := range d.TimeSources {
		eligible[i] = src.VKey
	}
	return WitnessPolicy{Required: 1, Eligible: eligible}
}
