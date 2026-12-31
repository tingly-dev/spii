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
// The tables are private: all access goes through the locked methods.
type Mapping struct {
	aliasToReal map[string]string
	realToAlias map[string]string

	mu       sync.RWMutex
	replacer *strings.Replacer // cached Restore replacer; nil = stale
}

// NewMapping returns an empty, ready-to-use Mapping.
func NewMapping() *Mapping {
	return &Mapping{aliasToReal: make(map[string]string), realToAlias: make(map[string]string)}
}

// Len reports how many values are recorded.
func (m *Mapping) Len() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.aliasToReal)
}

// AliasOf returns the alias recorded for a real value.
func (m *Mapping) AliasOf(real string) (string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.realToAlias[real]
	return a, ok
}

// RealOf returns the real value recorded for an alias.
func (m *Mapping) RealOf(alias string) (string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.aliasToReal[alias]
	return r, ok
}

// Aliases returns a copy of the alias -> real value table.
func (m *Mapping) Aliases() map[string]string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]string, len(m.aliasToReal))
	for k, v := range m.aliasToReal {
		out[k] = v
	}
	return out
}

func (m *Mapping) aliasFor(f AliasFunc, typ EntityType, real string) (string, error) {
	m.mu.RLock()
	alias, ok := m.realToAlias[real]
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
	if existing, ok := m.realToAlias[real]; ok { // lost a race
		return existing, nil
	}
	if other, taken := m.aliasToReal[alias]; taken && other != real {
		return "", ErrAliasCollision
	}
	if m.realToAlias == nil {
		m.realToAlias = make(map[string]string)
	}
	if m.aliasToReal == nil {
		m.aliasToReal = make(map[string]string)
	}
	m.realToAlias[real] = alias
	m.aliasToReal[alias] = real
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
	n := len(m.aliasToReal)
	m.mu.RUnlock()
	if r != nil || n == 0 {
		return r
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.replacer != nil {
		return m.replacer
	}
	aliases := make([]string, 0, len(m.aliasToReal))
	for a, real := range m.aliasToReal {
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
		pairs = append(pairs, a, m.aliasToReal[a])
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
