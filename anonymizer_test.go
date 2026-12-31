package spii

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func mustNew(t testing.TB, opts ...Option) *Anonymizer {
	t.Helper()
	a, err := New(opts...)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func anon(t testing.TB, a *Anonymizer, text string, m *Mapping) string {
	t.Helper()
	out, _, err := a.Anonymize(text, m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

const sample = "mail jane@example.com, card 4111 1111 1111 1111, ip 192.168.10.20"

func TestKeyedAliasDeterministicAcrossMappings(t *testing.T) {
	a := mustNew(t, WithKey([]byte("k1")))
	b := mustNew(t, WithKey([]byte("k1")))
	o1 := anon(t, a, sample, NewMapping())
	o2 := anon(t, b, sample, NewMapping()) // different Anonymizer and Mapping
	if o1 != o2 || o1 == sample {
		t.Fatalf("keyed aliases not stable:\n%q\n%q", o1, o2)
	}
}

func TestDifferentKeysDifferentAliases(t *testing.T) {
	o1 := anon(t, mustNew(t, WithKey([]byte("k1"))), sample, NewMapping())
	o2 := anon(t, mustNew(t, WithKey([]byte("k2"))), sample, NewMapping())
	if o1 == o2 {
		t.Fatal("different keys produced identical aliases")
	}
}

func TestRandomAliasesDifferPerMapping(t *testing.T) {
	a := mustNew(t)
	if anon(t, a, sample, NewMapping()) == anon(t, a, sample, NewMapping()) {
		t.Fatal("random aliases repeated across mappings")
	}
}

func TestTypesFilterRespected(t *testing.T) {
	a := mustNew(t, WithTypes(TypeEmail))
	m := NewMapping()
	out := anon(t, a, sample, m)
	if strings.Contains(out, "jane@example.com") {
		t.Fatal("email not replaced")
	}
	if !strings.Contains(out, "4111 1111 1111 1111") || !strings.Contains(out, "192.168.10.20") {
		t.Fatalf("filtered-out types were replaced: %q", out)
	}
	if m.Len() != 1 {
		t.Fatalf("mapping holds %d entries, want 1", m.Len())
	}
	if len(a.Detect(sample)) != 1 {
		t.Fatal("Detect ignored the type filter")
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	if _, err := New(WithKey(nil)); !errors.Is(err, ErrEmptyKey) {
		t.Fatalf("empty key: %v", err)
	}
	if _, err := New(WithTypes("NOPE")); !errors.Is(err, ErrUnknownType) {
		t.Fatalf("unknown type: %v", err)
	}
}

func TestNilMappingIsAnError(t *testing.T) {
	if _, _, err := mustNew(t).Anonymize(sample, nil); !errors.Is(err, ErrNilMapping) {
		t.Fatalf("got %v", err)
	}
}

func TestAliasFuncErrors(t *testing.T) {
	empty := mustNew(t, WithAliasFunc(func(EntityType, string) string { return "" }))
	if _, _, err := empty.Anonymize(sample, NewMapping()); !errors.Is(err, ErrBadAlias) {
		t.Fatalf("empty alias: %v", err)
	}
	same := mustNew(t, WithAliasFunc(func(EntityType, string) string { return "X" }))
	if _, _, err := same.Anonymize(sample, NewMapping()); !errors.Is(err, ErrAliasCollision) {
		t.Fatalf("collision: %v", err)
	}
}

func TestCustomAliasRestores(t *testing.T) {
	a := mustNew(t, WithAliasFunc(func(_ EntityType, v string) string { return "<" + fmt.Sprint(len(v)) + ">" }))
	m := NewMapping()
	out := anon(t, a, "x jane@example.com y", m)
	if out != "x <16> y" {
		t.Fatalf("got %q", out)
	}
	if back, _ := m.Restore(out); back != "x jane@example.com y" {
		t.Fatalf("restore: %q", back)
	}
}

type countingDetector struct {
	Detector
	calls *atomic.Int64
}

func (c countingDetector) Detect(text string) []Match {
	c.calls.Add(1)
	return c.Detector.Detect(text)
}

func TestSingleDetectionPass(t *testing.T) {
	var calls atomic.Int64
	var ds []Detector
	for _, d := range DefaultDetectors() {
		ds = append(ds, countingDetector{d, &calls})
	}
	a := mustNew(t, WithDetectors(ds...), WithKey([]byte("k")))
	anon(t, a, sample, NewMapping())
	if got := calls.Load(); got != int64(len(ds)) {
		t.Fatalf("detectors ran %d times, want exactly one pass (%d)", got, len(ds))
	}
}

func TestMappingReusedAcrossCallsAndAnonymizers(t *testing.T) {
	m := NewMapping()
	a := mustNew(t)
	o1 := anon(t, a, "jane@example.com", m)
	o2 := anon(t, mustNew(t), "again jane@example.com", m)
	if !strings.HasSuffix(o2, o1) || m.Len() != 1 {
		t.Fatalf("alias not reused: %q %q len=%d", o1, o2, m.Len())
	}
}

func TestZeroMappingUsable(t *testing.T) {
	var m Mapping
	out := anon(t, mustNew(t), "jane@example.com", &m)
	if back, ok := m.Restore(out); !ok || back != "jane@example.com" {
		t.Fatalf("got %q %v", back, ok)
	}
}

func TestConcurrentUse(t *testing.T) {
	a := mustNew(t, WithKey([]byte("k")))
	m := NewMapping()
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				text := fmt.Sprintf("user%d@example.com and shared@example.com", (g*50+i)%20)
				out, _, err := a.Anonymize(text, m)
				if err != nil {
					t.Error(err)
					return
				}
				if back, _ := m.Restore(out); back != text {
					t.Errorf("round trip: %q != %q", back, text)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	if m.Len() != 21 {
		t.Fatalf("mapping has %d entries, want 21", m.Len())
	}
}

func TestRoundTripStructured(t *testing.T) {
	a := mustNew(t, WithKey([]byte("k")))
	m := NewMapping()
	in := map[string]interface{}{"to": "jane@example.com", "cc": []interface{}{"john@example.com", "plain"}, "n": 3}
	out, changed, err := a.AnonymizeValue(in, m)
	if err != nil || !changed {
		t.Fatalf("%v %v", changed, err)
	}
	if in["to"] != "jane@example.com" {
		t.Fatal("input mutated")
	}
	back, _ := a.RestoreValue(out, m)
	if fmt.Sprint(back) != fmt.Sprint(in) {
		t.Fatalf("got %v want %v", back, in)
	}
}

func TestRestoreIsSinglePass(t *testing.T) {
	// A real value that itself looks like another alias must not be re-expanded.
	m := NewMapping()
	m.AliasToReal = map[string]string{"A1": "B1", "B1": "secret"}
	if got, _ := m.Restore("A1 B1"); got != "B1 secret" {
		t.Fatalf("got %q", got)
	}
}

func TestLegacyWrappers(t *testing.T) {
	m := NewMapping()
	out, ok := Anonymize(sample, m, TypeEmail)
	if !ok || strings.Contains(out, "jane@") || !strings.Contains(out, "192.168.10.20") {
		t.Fatalf("legacy filter: %q", out)
	}
	if back, _ := Restore(out, m); back != sample {
		t.Fatalf("legacy restore: %q", back)
	}
	if got, ok := Anonymize(sample, nil); ok || got != sample {
		t.Fatal("nil mapping should be a no-op")
	}
}

// --- benchmarks ---

var benchText = strings.Repeat("Hello team. Contact jane@example.com or +1-415-555-0132 about ticket 42; "+
	"server 192.168.10.20 key sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH. Lorem ipsum dolor sit amet. ", 200)

// BenchmarkTwoPassSeed is the pre-redesign flow tingly-box had to use for
// stable aliases: Detect to seed the mapping with derived aliases, then
// Anonymize, which detects again.
func BenchmarkTwoPassSeed(b *testing.B) {
	alias, _ := KeyedAlias([]byte("k"))
	b.SetBytes(int64(len(benchText)))
	for i := 0; i < b.N; i++ {
		m := NewMapping()
		for _, match := range Detect(benchText) {
			a := alias(match.Type, match.Value)
			m.RealToAlias[match.Value] = a
			m.AliasToReal[a] = match.Value
		}
		Anonymize(benchText, m)
	}
}

func BenchmarkSinglePassKeyed(b *testing.B) {
	a := mustNew(b, WithKey([]byte("k")))
	b.SetBytes(int64(len(benchText)))
	for i := 0; i < b.N; i++ {
		if _, _, err := a.Anonymize(benchText, NewMapping()); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRestore(b *testing.B) {
	a := mustNew(b, WithKey([]byte("k")))
	m := NewMapping()
	out := anon(b, a, benchText, m)
	b.SetBytes(int64(len(out)))
	for i := 0; i < b.N; i++ {
		m.Restore(out)
	}
}

// Prompt-cache property: turn 2 re-sends turn 1's history plus new text, each
// request with a fresh Mapping. The anonymized prefix must be byte-identical.
func TestPrefixStableAcrossRequests(t *testing.T) {
	a := mustNew(t, WithKey([]byte("k")))
	turn1 := "mail jane@example.com from 192.168.10.20."
	turn2 := turn1 + " Also cc john@example.com."
	o1 := anon(t, a, turn1, NewMapping())
	o2 := anon(t, a, turn2, NewMapping())
	if !strings.HasPrefix(o2, o1) {
		t.Fatalf("prefix changed:\n%q\n%q", o1, o2)
	}
}
