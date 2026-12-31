package spii

import "sort"

// registry holds every built-in detector, in a fixed order so overlapping
// matches (e.g. a JWT substring that also looks like a generic token) are
// resolved deterministically: first registered wins a byte range.
//
// It is only written from init functions and never mutated afterwards, so it
// is safe for concurrent reads. Callers customise the detector set per
// Anonymizer (see WithDetectors) instead of touching package state.
var registry []Detector

func register(d Detector) {
	registry = append(registry, d)
}

// DefaultDetectors returns a copy of the built-in detectors, in priority
// order. Use it with WithDetectors to extend or reorder the default set.
func DefaultDetectors() []Detector {
	return append([]Detector(nil), registry...)
}

// Detect runs every built-in detector over text and returns all matches,
// ordered by Start. When types is non-empty, only those entity types are
// checked. Overlapping matches are pruned: a later detector's match is
// dropped if it overlaps a byte range an earlier detector already claimed.
//
// For repeated use, or to detect and anonymize in one pass, build an
// Anonymizer with New instead.
func Detect(text string, types ...EntityType) []Match {
	return detectWith(filterDetectors(registry, types), text)
}

func filterDetectors(ds []Detector, types []EntityType) []Detector {
	if len(types) == 0 {
		return ds
	}
	want := make(map[EntityType]bool, len(types))
	for _, t := range types {
		want[t] = true
	}
	out := make([]Detector, 0, len(ds))
	for _, d := range ds {
		if want[d.Type()] {
			out = append(out, d)
		}
	}
	return out
}

// detectWith runs ds in priority order over text. claimed stays sorted by
// Start and disjoint, so each overlap check is a binary search.
func detectWith(ds []Detector, text string) []Match {
	var claimed []Match
	for _, d := range ds {
		for _, m := range d.Detect(text) {
			i := sort.Search(len(claimed), func(i int) bool { return claimed[i].End > m.Start })
			if i < len(claimed) && claimed[i].Start < m.End {
				continue // overlaps an earlier detector's match
			}
			claimed = append(claimed, Match{})
			copy(claimed[i+1:], claimed[i:])
			claimed[i] = m
		}
	}
	return claimed
}
