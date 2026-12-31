package spii

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Errors returned by New and the Anonymizer methods.
var (
	// ErrNilMapping: an Anonymizer was asked to anonymize without a Mapping.
	// (The legacy Anonymize function silently returned the text unchanged,
	// which leaks PII when the caller forgets to create a mapping.)
	ErrNilMapping = errors.New("spii: nil Mapping")
	// ErrEmptyKey: WithKey was given an empty key.
	ErrEmptyKey = errors.New("spii: empty alias key")
	// ErrUnknownType: WithTypes names a type no configured detector handles.
	ErrUnknownType = errors.New("spii: no detector for entity type")
	// ErrBadAlias: an AliasFunc returned an empty alias.
	ErrBadAlias = errors.New("spii: alias function returned an empty alias")
	// ErrAliasCollision: an AliasFunc returned the same alias for two
	// different real values, which would make Restore ambiguous.
	ErrAliasCollision = errors.New("spii: alias collision")
)

// AliasFunc produces the alias token for a detected value. It must be
// deterministic only if the caller wants stable aliases, must be safe for
// concurrent use, and must return distinct non-empty aliases for distinct
// values (otherwise the call fails with ErrAliasCollision). It is called at
// most once per distinct value per Mapping.
type AliasFunc func(typ EntityType, value string) string

// RandomAlias is the default AliasFunc: AliasTokenPrefix + type + 96 random
// bits. Aliases differ on every Mapping, so they cannot be correlated across
// conversations (and do not preserve prompt-cache prefixes either).
func RandomAlias(typ EntityType, _ string) string {
	return randomAlias(typ)
}

// KeyedAlias returns an AliasFunc that derives the alias from
// HMAC-SHA256(key, type || 0x00 || value). The same key, type and value
// always give the same alias, in any Mapping, process or restart; different
// keys give unrelated aliases, and the alias does not reveal the value
// without the key. Use it when the aliased text is sent upstream repeatedly
// and a stable prefix matters (e.g. LLM prompt caching).
func KeyedAlias(key []byte) (AliasFunc, error) {
	if len(key) == 0 {
		return nil, ErrEmptyKey
	}
	k := append([]byte(nil), key...)
	return func(typ EntityType, value string) string {
		mac := hmac.New(sha256.New, k)
		mac.Write([]byte(typ))
		mac.Write([]byte{0})
		mac.Write([]byte(value))
		return AliasTokenPrefix + string(typ) + "_" + strings.ToUpper(hex.EncodeToString(mac.Sum(nil)[:12]))
	}, nil
}

// Option configures an Anonymizer.
type Option func(*config)

type config struct {
	types     []EntityType
	detectors []Detector
	alias     AliasFunc
	key       []byte
	hasKey    bool
}

// WithTypes restricts detection and replacement to the given entity types.
// The filter is applied to the one detection pass, so nothing outside it is
// ever detected, aliased or recorded in a Mapping. Default: all types.
func WithTypes(types ...EntityType) Option {
	return func(c *config) { c.types = append(c.types, types...) }
}

// WithDetectors replaces the detector set (default: DefaultDetectors()).
// Earlier detectors win overlapping byte ranges.
func WithDetectors(ds ...Detector) Option {
	return func(c *config) { c.detectors = append([]Detector(nil), ds...) }
}

// WithAliasFunc sets how aliases are generated (default: RandomAlias).
// It overrides WithKey.
func WithAliasFunc(f AliasFunc) Option {
	return func(c *config) { c.alias = f }
}

// WithKey selects keyed deterministic aliases (see KeyedAlias).
func WithKey(key []byte) Option {
	return func(c *config) { c.key, c.hasKey = key, true }
}

// An Anonymizer detects and replaces PII in one pass using a fixed
// configuration. It is immutable after New and safe for concurrent use; all
// per-conversation state lives in the Mapping passed to each call.
type Anonymizer struct {
	detectors []Detector
	alias     AliasFunc
}

// New builds an Anonymizer. It fails on a bad configuration (empty key, a
// type filter that no detector can satisfy) rather than silently detecting
// nothing.
func New(opts ...Option) (*Anonymizer, error) {
	var c config
	for _, o := range opts {
		o(&c)
	}
	ds := c.detectors
	if ds == nil {
		ds = registry
	}
	if len(c.types) > 0 {
		have := make(map[EntityType]bool, len(ds))
		for _, d := range ds {
			have[d.Type()] = true
		}
		for _, t := range c.types {
			if !have[t] {
				return nil, fmt.Errorf("%w: %q", ErrUnknownType, t)
			}
		}
		ds = filterDetectors(ds, c.types)
	}
	alias := c.alias
	if alias == nil {
		if c.hasKey {
			f, err := KeyedAlias(c.key)
			if err != nil {
				return nil, err
			}
			alias = f
		} else {
			alias = RandomAlias
		}
	}
	return &Anonymizer{detectors: ds, alias: alias}, nil
}

// Detect returns the matches Anonymize would replace, without a Mapping.
func (a *Anonymizer) Detect(text string) []Match {
	if text == "" {
		return nil
	}
	return detectWith(a.detectors, text)
}

// Anonymize detects once and replaces each match with its alias, recording
// the pair in mapping. It reports whether text changed.
func (a *Anonymizer) Anonymize(text string, mapping *Mapping) (string, bool, error) {
	if mapping == nil {
		return text, false, ErrNilMapping
	}
	if text == "" {
		return text, false, nil
	}
	matches := detectWith(a.detectors, text)
	if len(matches) == 0 {
		return text, false, nil
	}
	var b strings.Builder
	b.Grow(len(text))
	last := 0
	for _, m := range matches {
		alias, err := mapping.aliasFor(a.alias, m.Type, m.Value)
		if err != nil {
			return text, false, err
		}
		b.WriteString(text[last:m.Start])
		b.WriteString(alias)
		last = m.End
	}
	b.WriteString(text[last:])
	return b.String(), true, nil
}

// AnonymizeValue walks a decoded JSON-like value (string, []interface{},
// map[string]interface{}; anything else is returned unchanged) and
// anonymizes every string in it, e.g. tool-call arguments.
func (a *Anonymizer) AnonymizeValue(value interface{}, mapping *Mapping) (interface{}, bool, error) {
	return walkStrings(value, func(s string) (string, bool, error) { return a.Anonymize(s, mapping) })
}

// Restore replaces every alias in mapping found in text with its real value.
func (a *Anonymizer) Restore(text string, mapping *Mapping) (string, bool) {
	return mapping.Restore(text)
}

// RestoreValue is AnonymizeValue's inverse.
func (a *Anonymizer) RestoreValue(value interface{}, mapping *Mapping) (interface{}, bool) {
	v, ok, _ := walkStrings(value, func(s string) (string, bool, error) {
		r, ok := mapping.Restore(s)
		return r, ok, nil
	})
	return v, ok
}

// walkStrings applies f to every string in a JSON-like value, copying only
// the containers that changed.
func walkStrings(value interface{}, f func(string) (string, bool, error)) (interface{}, bool, error) {
	switch typed := value.(type) {
	case string:
		s, ok, err := f(typed)
		return s, ok, err
	case []interface{}:
		next := make([]interface{}, len(typed))
		changed := false
		for i := range typed {
			v, ok, err := walkStrings(typed[i], f)
			if err != nil {
				return value, false, err
			}
			next[i] = v
			changed = changed || ok
		}
		if !changed {
			return value, false, nil
		}
		return next, true, nil
	case map[string]interface{}:
		next := make(map[string]interface{}, len(typed))
		changed := false
		for k, item := range typed {
			v, ok, err := walkStrings(item, f)
			if err != nil {
				return value, false, err
			}
			next[k] = v
			changed = changed || ok
		}
		if !changed {
			return value, false, nil
		}
		return next, true, nil
	default:
		return value, false, nil
	}
}
