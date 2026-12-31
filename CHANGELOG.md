# Changelog

## v0.2.0 (proposed) — breaking

Removes everything deprecated in v0.1.0. Only the `spii.New(...)` API remains.

### Removed

| Removed | Use instead |
|---|---|
| `spii.Detect(text, types...)` | `an.Detect(text)` on an `Anonymizer` built with `spii.New(spii.WithTypes(types...))` |
| `spii.Anonymize(text, m, types...)` | `an.Anonymize(text, m)` → `(string, bool, error)`; nil `m` is `ErrNilMapping` |
| `spii.Restore(text, m)` | `m.Restore(text)` |
| `spii.AnonymizeValue(v, m, types...)` | `an.AnonymizeValue(v, m)` → `(any, bool, error)` |
| `spii.RestoreValue(v, m)` | `an.RestoreValue(v, m)` (or `spii.New()` then call it) |
| `spii.MayContainAlias(text)` | `strings.Contains(text, spii.AliasTokenPrefix)`; or just call `m.Restore` |
| `Mapping.AliasToReal`, `Mapping.RealToAlias` (exported maps) | `m.AliasOf(real)`, `m.RealOf(alias)`, `m.Len()`, `m.Aliases()` (copy) |
| JSON tags on `Mapping` | none; `Mapping` is no longer JSON-serialisable. Persist `m.Aliases()` yourself |

Pre-seeding a Mapping by writing its maps is no longer possible (or needed):
use `WithKey`/`WithAliasFunc` for stable aliases.

### Kept

`New`, options (`WithTypes`, `WithDetectors`, `WithKey`, `WithAliasFunc`),
`KeyedAlias`, `RandomAlias`, `DefaultDetectors`, `NewMapping` (and the usable
zero `Mapping`), `Mapping.Restore/AliasOf/RealOf/Len/Aliases`,
`Anonymizer.Detect/Anonymize/AnonymizeValue/Restore/RestoreValue`.

## v0.1.0

Anonymizer redesign (keyed aliases, single pass, concurrency-safe Mapping).
