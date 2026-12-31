package spii

import (
	"crypto/rand"
	"encoding/hex"
	"sort"
	"strings"
	"sync"
)

// AliasTokenPrefix marks every token this package emits in place of
// detected PII/secrets.
const AliasTokenPrefix = "TINGLY_PII_"

// Mapping records the real-value <-> alias substitutions made across one
// conversation, so the same real value keeps the same alias and aliases can
// be restored later.
//
// A Mapping is safe for concurrent use through its methods and may be reused
// across any number of Anonymize/Restore calls, including on different
// Anonymizers (a value already in the Mapping keeps its alias). The zero
// value is ready to use.
//
// The exported fields are kept for JSON persistence and backward
// compatibility. Reading them while another goroutine anonymizes, or writing
// them directly, is a data race; use the methods instead.
type Mapping struct {
	AliasToReal map[string]string `json:"alias_to_real,omitempty"`
	RealToAlias map[string]string `json:"real_to_alias,omitempty"`

	mu       sync.RWMutex
	replacer *strings.Replacer // cached Restore replacer; nil = stale
}

// NewMapping returns an empty, ready-to-use Mapping.
func NewMapping() *Mapping {
	return &Mapping{AliasToReal: make(map[string]string), RealToAlias: make(map[string]string)}
}

// Len reports how many values are recorded.
func (m *Mapping) Len() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.AliasToReal)
}

// AliasOf returns the alias recorded for a real value.
func (m *Mapping) AliasOf(real string) (string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.RealToAlias[real]
	return a, ok
}

// RealOf returns the real value recorded for an alias.
func (m *Mapping) RealOf(alias string) (string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.AliasToReal[alias]
	return r, ok
}

// Aliases returns a copy of the alias -> real value table.
func (m *Mapping) Aliases() map[string]string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]string, len(m.AliasToReal))
	for k, v := range m.AliasToReal {
		out[k] = v
	}
	return out
}

// MayContainAlias is a cheap pre-check: a text with no default alias prefix
// cannot need restoring. (Mapping.Restore does not rely on it, so custom
// AliasFuncs with other prefixes still restore.)
func MayContainAlias(text string) bool {
	return text != "" && strings.Contains(text, AliasTokenPrefix)
}

func (m *Mapping) aliasFor(f AliasFunc, typ EntityType, real string) (string, error) {
	m.mu.RLock()
	alias, ok := m.RealToAlias[real]
	m.mu.RUnlock()
	if ok {
		return alias, nil
	}
	alias = f(typ, real)
	if alias == "" {
		return "", ErrBadAlias
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.RealToAlias[real]; ok { // lost a race
		return existing, nil
	}
	if other, taken := m.AliasToReal[alias]; taken && other != real {
		return "", ErrAliasCollision
	}
	if m.RealToAlias == nil {
		m.RealToAlias = make(map[string]string)
	}
	if m.AliasToReal == nil {
		m.AliasToReal = make(map[string]string)
	}
	m.RealToAlias[real] = alias
	m.AliasToReal[alias] = real
	m.replacer = nil
	return alias, nil
}

// Restore replaces every recorded alias in text with its real value in a
// single left-to-right pass (longest alias first at a given position), so
// a restored value is never re-scanned for aliases. It reports whether text
// changed.
func (m *Mapping) Restore(text string) (string, bool) {
	if m == nil || text == "" {
		return text, false
	}
	r := m.restorer()
	if r == nil {
		return text, false
	}
	out := r.Replace(text)
	return out, out != text
}

func (m *Mapping) restorer() *strings.Replacer {
	m.mu.RLock()
	r := m.replacer
	n := len(m.AliasToReal)
	m.mu.RUnlock()
	if r != nil || n == 0 {
		return r
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.replacer != nil {
		return m.replacer
	}
	aliases := make([]string, 0, len(m.AliasToReal))
	for a, real := range m.AliasToReal {
		if a != "" && real != "" {
			aliases = append(aliases, a)
		}
	}
	if len(aliases) == 0 {
		return nil
	}
	sort.Slice(aliases, func(i, j int) bool {
		if len(aliases[i]) != len(aliases[j]) {
			return len(aliases[i]) > len(aliases[j])
		}
		return aliases[i] < aliases[j]
	})
	pairs := make([]string, 0, 2*len(aliases))
	for _, a := range aliases {
		pairs = append(pairs, a, m.AliasToReal[a])
	}
	m.replacer = strings.NewReplacer(pairs...)
	return m.replacer
}

func randomAlias(typ EntityType) string {
	buf := make([]byte, 12)
	// crypto/rand.Read on the standard reader never returns an error; a
	// fallback here would only mask a broken entropy source.
	_, _ = rand.Read(buf)
	return AliasTokenPrefix + string(typ) + "_" + strings.ToUpper(hex.EncodeToString(buf))
}

// legacy builds the Anonymizer behind the deprecated functions: the default
// detectors, random aliases, and the per-call type filter.
func legacy(types []EntityType) *Anonymizer {
	return &Anonymizer{detectors: filterDetectors(registry, types), alias: RandomAlias}
}

// Anonymize detects PII/secrets in text and replaces each match with an alias
// recorded in mapping. It reports whether text was changed. A nil mapping
// returns text unchanged.
//
// Deprecated: use New(...).Anonymize, which detects once with a fixed
// configuration, supports keyed/custom aliases and reports errors.
func Anonymize(text string, mapping *Mapping, types ...EntityType) (string, bool) {
	out, ok, err := legacy(types).Anonymize(text, mapping)
	if err != nil {
		return text, false
	}
	return out, ok
}

// Restore replaces every alias in text with the real value it stands for.
//
// Deprecated: use Mapping.Restore.
func Restore(text string, mapping *Mapping) (string, bool) {
	return mapping.Restore(text)
}

// AnonymizeValue anonymizes every string in a decoded JSON-like value.
//
// Deprecated: use Anonymizer.AnonymizeValue.
func AnonymizeValue(value interface{}, mapping *Mapping, types ...EntityType) (interface{}, bool) {
	v, ok, err := legacy(types).AnonymizeValue(value, mapping)
	if err != nil {
		return value, false
	}
	return v, ok
}

// RestoreValue is AnonymizeValue's inverse.
//
// Deprecated: use Anonymizer.RestoreValue.
func RestoreValue(value interface{}, mapping *Mapping) (interface{}, bool) {
	return legacy(nil).RestoreValue(value, mapping)
}
