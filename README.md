# spii

A zero-dependency Go library that finds structured, high-confidence personal
data and secret strings in free text — emails, phone numbers, payment cards,
government ID numbers, IP addresses, and API keys/tokens for a wide range of
LLM and cloud providers.

```go
import "github.com/tingly-dev/spii"

// Reversibly pseudonymize. Configure once, share freely (concurrency-safe).
an, err := spii.New(
	spii.WithTypes(spii.TypeEmail, spii.TypePhoneCN), // default: all types
	spii.WithKey(key), // stable aliases: same key+value => same alias, any request
)
matches := an.Detect(text) // detection only, same filter/detectors, no Mapping
mapping := spii.NewMapping() // per conversation; reusable, concurrency-safe
anonymized, changed, err := an.Anonymize(text, mapping) // one detection pass
restored, _ := mapping.Restore(anonymized)
```

Options: `WithTypes`, `WithDetectors` (extend/replace the detector set, see
`DefaultDetectors`), `WithKey` (HMAC-SHA256 keyed deterministic aliases) or
`WithAliasFunc` (your own). Without a key, aliases are random per Mapping.
Upgrading from v0.1: see [CHANGELOG.md](CHANGELOG.md). Design rationale: [docs/api-design.md](docs/api-design.md).

## Scope

`spii` only detects data with a verifiable shape: a regex, plus a checksum or
format rule where one exists. It deliberately does not attempt free-text
entity recognition (person names, street addresses) — no local,
dependency-free Go library does that reliably across English and Chinese, and
guessing would trade false positives (redacting ordinary words) for a false
sense of coverage.

## Accuracy

`bench/bench_test.go` scores precision/recall/F1 per entity type against a
curated corpus (`bench/testdata/cases.json`) and fails if any type drops
below its floor. Run it with:

```sh
go test ./bench/...
```

## License

Dual-licensed under the Mozilla Public License 2.0 (see `LICENSE.txt`) and a
commercial license from Tingly Inc. (see `LICENSE-COMMERCIAL.txt`).
