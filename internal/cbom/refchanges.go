package cbom

import "errors"

// RefChange describes a component of an earlier CBOM whose bom-ref is not
// found in the same way today.
type RefChange struct {
	Type, Name string
	Old        string // bom-ref in the earlier CBOM
	New        string // bom-ref the same content has today
	// Missing is set if the current CBOM has no component New, that is, the
	// component itself is gone or its content changed.
	Missing bool
}

// RefChanges reports which components of earlier have another bom-ref today,
// in the order of earlier. The bom-refs are recomputed from the content of
// earlier; nested components are compared with the top-level place that Merge
// gives them. If current is not nil, components that current does not contain
// under the recomputed bom-ref are reported too, even if Old equals New.
// An empty result means: every bom-ref of earlier is valid for current.
// Findings and evidence that name an old bom-ref can be mapped with Old and New.
func RefChanges(earlier, current *BOM) ([]RefChange, error) {
	if earlier == nil {
		return nil, errors.New("cbom: nil BOM")
	}
	old, err := clone(earlier)
	if err != nil {
		return nil, err
	}
	made, err := flatten(old)
	if err != nil {
		return nil, err
	}
	refs := make([]string, len(old.Components))
	for i := range old.Components {
		if r := old.Components[i].BOMRef; !made[r] {
			refs[i] = r
		}
		if err := redact(&old.Components[i]); err != nil {
			return nil, err
		}
	}
	if _, err := assignRefs(old.Components, keepRef, nil); err != nil {
		return nil, err
	}
	have := map[string]bool{}
	if current != nil {
		for i := range current.Components {
			have[current.Components[i].BOMRef] = true
		}
	}
	var out []RefChange
	for i := range old.Components {
		c := &old.Components[i]
		if current != nil && !have[c.BOMRef] && c.Type != TypeCryptoAsset && c.Type != TypeFile {
			// Merge names other components by content.
			r, err := contentRef(c)
			if err != nil {
				return nil, err
			}
			if have[r] {
				c.BOMRef = r
			}
		}
		missing := current != nil && !have[c.BOMRef]
		if refs[i] != c.BOMRef || missing {
			out = append(out, RefChange{Type: c.Type, Name: c.Name, Old: refs[i], New: c.BOMRef, Missing: missing})
		}
	}
	return out, nil
}
