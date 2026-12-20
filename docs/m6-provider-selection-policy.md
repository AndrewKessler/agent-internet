# M6.2 multi-signal provider selection policy

## Purpose

M6.2 defines a deterministic core policy for ranking providers after descriptor relevance discovery. It combines relevance, independently derived trust, observed availability and comparable quoted price.

This increment provides the policy and validation rules. It does not yet claim that the server has connected every evidence source to the policy or expose a public provider-selection endpoint.

## Evidence inputs

Each candidate supplies:

- `provider_id`: stable provider identifier.
- `relevance_score`: descriptor relevance, 0 to 1000, from M6.1 or another explicit relevance evaluator.
- `trust_score`: policy-derived trust, 0 to 1000, from a trusted internal adapter.
- `availability_basis_points`: observed availability, 0 to 10000.
- `price_microunits`: optional comparable quoted price in the caller-defined smallest currency unit.

Trust and availability must not be copied from self-asserted descriptor metadata. Price must come from a quote with a defined unit, scope and validity period. M6.2 does not prescribe or fabricate those upstream measurements.

## Policy

The default weights are:

| Dimension | Weight |
| --- | ---: |
| Relevance | 400 |
| Trust | 250 |
| Availability | 250 |
| Price | 100 |
| Total | 1000 |

All dimensions are normalized to a 0 to 1000 scale. Availability basis points are divided by ten. Relative price score is calculated against the cheapest quoted candidate in the current selection set; the cheapest receives 1000 and more expensive offers receive a proportionally lower score. A missing price receives zero price points. The policy can require a price, in which case unpriced candidates are excluded.

Trust and availability thresholds are hard eligibility filters, not merely score deductions. This allows an operator to reject candidates below minimum requirements even if they are cheap or highly relevant.

Results are sorted by descending total score and then ascending provider ID for deterministic tie-breaking. Duplicate provider IDs, out-of-range evidence and invalid weight totals are rejected.

## Security and limitations

A score is a decision-support output, not a guarantee. It does not establish that a provider will perform correctly, that a quote remains available, or that a measured availability window predicts future uptime.

The selection adapter must derive trust from explicit identity and policy evidence, availability from observed health data with a defined measurement window, and price from comparable provider quotes. The core selector deliberately accepts these as inputs without pretending that descriptor metadata proves them.

The next integration increment will connect the selector to verified registry/route provenance and locally observed peer or endpoint health, then define a signed, expiring price-quote model before exposing an end-to-end selection endpoint.
