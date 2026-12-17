# spii

A zero-dependency Go library that finds structured, high-confidence personal
data and secret strings in free text — emails, phone numbers, payment cards,
government ID numbers, IP addresses, and API keys/tokens for a wide range of
LLM and cloud providers.

```go
import "github.com/tingly-dev/spii"

matches := spii.Detect(text)

// Reversibly pseudonymize: replace each match with a stable alias token,
// then restore it later.
mapping := spii.NewMapping()
anonymized, _ := spii.Anonymize(text, mapping)
restored, _ := spii.Restore(anonymized, mapping)
```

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
