# M6.1 ranked agent discovery

## Purpose

M6.1 adds a ranked search path over the signed agent descriptors introduced in M5. It preserves the existing exact-capability discovery endpoint and adds a separate search endpoint with deterministic relevance scores.

## API

`GET /v1/agents/search`

Query parameters:

- `capability` (optional): exact capability identifier. When supplied, descriptors without that capability are excluded.
- `q` (optional): free-text query, up to 256 bytes.
- `limit` (optional): result count from 1 to 100; defaults to 20.

At least one of `capability` or `q` must be supplied. Expired descriptors are excluded.

The response is an array of objects containing:

- `descriptor`: the original signed descriptor.
- `score`: deterministic relevance score.
- `matched_terms`: normalized text terms that contributed to the score.

Results are sorted by descending score, then ascending agent ID for stable tie-breaking.

## Initial scoring

An exact requested capability contributes 100 points and acts as a required filter.

For each free-text term, the highest matching field weight is added:

| Match | Points |
| --- | ---: |
| Capability identifier | 30 |
| Agent name | 20 |
| Capability description | 12 |
| Agent description | 8 |

Text matching is case-insensitive. A text-only query returns descriptors with at least one matching term. When an exact capability filter is also supplied, that capability remains the eligibility condition and text relevance ranks the eligible descriptors.

## Trust and operational signals

The score in M6.1 measures descriptor relevance only. It is not a trust score and must not be interpreted as proof of quality, safety, availability, or capability.

Trust, route provenance, measured availability, endpoint health and provider price require separate sources and explicit semantics. They will be incorporated in later M6 increments rather than inferred from self-asserted descriptor metadata. Descriptor signatures and M5 identity bindings remain the basis for publisher authentication; they do not validate the truth of advertised capabilities.

## Compatibility

The existing `GET /v1/agents/discover?capability=...` endpoint is unchanged and continues to return exact-match signed descriptors. The ranked search API is additive.
