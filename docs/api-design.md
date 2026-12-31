# API design notes

Why the pseudonymization API looks the way it does (decision record).

## Problems in the original API

1. **No pluggable aliases.** `Anonymize` always minted random tokens, so
   callers wanting stable aliases (same value -> same token across requests,
   to keep upstream prompt caches hitting) had to pre-seed the Mapping.
2. **Detection and anonymization could not share a pass.** The seeding
   workaround called `Detect`, then `Anonymize` detected again: 2x scan cost.
3. **Inconsistent filtering.** `types` was a per-call variadic on `Anonymize`
   and `Detect` but not on seeding, so a caller's own pre-pass could record
   types that were never meant to be replaced.
4. **Global state.** Alias generation could only be customised through
   process-wide variables in callers; the detector registry was a mutable
   package var with no per-use override.
5. **Mapping ownership/concurrency undefined.** Exported plain maps, no lock,
   unusable zero value in some paths, no documented reuse rules.
6. **Error handling.** A nil Mapping silently returned unmodified text (a PII
   leak on a caller bug); an unknown type filter silently matched nothing.
7. **Option sprawl.** Every function (`Detect`, `Anonymize`, `AnonymizeValue`)
   repeated `types ...EntityType`; each new knob would be another parameter.
8. **Smaller issues.** `Restore` re-sorted aliases and did N `ReplaceAll`
   passes per call (and could re-expand a restored value that looked like an
   alias); overlap pruning and sorting in `Detect` were O(n^2).

## Decisions

- **`New(opts...) (*Anonymizer, error)`** — configuration happens once
  (`WithTypes`, `WithDetectors`, `WithKey` / `WithAliasFunc`). The Anonymizer
  is immutable, so it is safe to share; per-conversation state lives only in
  the `Mapping`. Different type sets = different Anonymizers (cheap).
- **`AliasFunc` + built-in `KeyedAlias`** — one extension point; the common
  case (HMAC-SHA256 over type and value with a caller key) is built in.
  Aliases keep the `TINGLY_PII_<TYPE>_<24 hex>` shape. Key choice is
  per-Anonymizer, never global.
- **One detection pass.** `Anonymizer.Anonymize` detects once, aliases while
  replacing. With keyed aliases no seeding is needed at all.
- **Filter applies to the detection pass**, so nothing outside the filter is
  detected, aliased or recorded.
- **Mapping is concurrency-safe via methods** (`AliasOf`, `RealOf`, `Len`,
  `Aliases`, `Restore`), usable as a zero value, reusable across calls and
  Anonymizers. An alias is computed at most once per value per Mapping.
- **Errors are explicit**: `ErrNilMapping`, `ErrEmptyKey`, `ErrUnknownType`,
  `ErrBadAlias`, `ErrAliasCollision` (a collision would make `Restore`
  ambiguous, so it must fail loudly).
- **Restore is a single pass** (cached `strings.Replacer`, longest alias
  first), so restored text is never rescanned.
- **No package-level mutable state**: the registry is written only in `init`;
  `DefaultDetectors()` returns a copy.

## Removal of the original API (v0.2.0)

The first redesign (v0.1.0) kept the old package-level functions as
`Deprecated` wrappers. Since spii was barely adopted, v0.2.0 removes them
rather than carrying a compatibility layer:

- `Detect`, `Anonymize`, `Restore`, `AnonymizeValue`, `RestoreValue`,
  `MayContainAlias` are gone. Plain detection without anonymizing stays as
  `(*Anonymizer).Detect`, because it honours the same type filter and detector
  set as `Anonymize` (so "what would be replaced" and "what is replaced" cannot
  drift), and the bench corpus needs it.
- `Mapping`'s maps are unexported; every access takes the lock. JSON
  persistence of a Mapping is no longer offered (the struct tags went with the
  fields); persist `Aliases()` yourself if needed. Nothing in the repo or its
  known consumer serialised a Mapping.
- The old nil-Mapping behaviour (silently return the text) was already gone
  from the new API: `ErrNilMapping`.
- Behavioural nuance carried over from v0.1.0: `Restore` is one pass, so a
  real value that equals another alias is not expanded a second time.

See [CHANGELOG.md](../CHANGELOG.md) for the migration table.
