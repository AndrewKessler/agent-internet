# M6 provider selection policy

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

M6.3 clarifies the treatment of optional commercial evidence. A missing price is not a price of zero and is not evidence that a provider is expensive. When price is absent and not required, its weight is removed from that candidate's score denominator; the remaining available dimensions are renormalized. This means ordinary free or unpriced discovery is not penalized merely because no quote exists. When a caller is explicitly comparing commercial offers, it can set `require_price` to exclude unpriced candidates.

Relative price is calculated only among candidates that pass the policy's hard trust and availability filters. An ineligible low-price candidate therefore cannot distort the scores of eligible providers.

The default weights are:

| Dimension | Weight |
| --- | ---: |
| Relevance | 400 |
| Trust | 250 |
| Availability | 250 |
| Price | 100 |
| Total | 1000 |

All dimensions are normalized to a 0 to 1000 scale. Availability basis points are divided by ten. Relative price score is calculated against the cheapest quoted candidate in the current selection set; the cheapest receives 1000 and more expensive offers receive a proportionally lower score. A missing price is reported as unavailable and omitted from the weighted score when pricing is optional. The policy can require a price, in which case unpriced candidates are excluded.

Trust and availability thresholds are hard eligibility filters, not merely score deductions. This allows an operator to reject candidates below minimum requirements even if they are cheap or highly relevant.

Results are sorted by descending total score and then ascending provider ID for deterministic tie-breaking. Duplicate provider IDs, out-of-range evidence and invalid weight totals are rejected.

## Security and limitations

A score is a decision-support output, not a guarantee. It does not establish that a provider will perform correctly, that a quote remains available, or that a measured availability window predicts future uptime.

The selection adapter must derive trust from explicit identity and policy evidence, availability from observed health data with a defined measurement window, and price from comparable provider quotes. The core selector deliberately accepts these as inputs without pretending that descriptor metadata proves them.

The next integration increment will connect the selector to verified registry/route provenance and carefully scoped local health observations. Peer-to-peer liveness must not be misrepresented as endpoint uptime. A subsequent increment will define a signed, expiring price-quote model before exposing an end-to-end selection endpoint.


## M6.4 explicit endpoint-availability evidence

M6.4 makes endpoint availability explicitly optional in the core candidate model. A candidate can carry independently observed availability (0 to 10000 basis points), or `None` when no endpoint-health measurement exists.

When no minimum availability threshold is configured, an unmeasured endpoint remains eligible and the availability weight is removed from that candidate's score denominator. The selector does not convert unknown availability into zero. If an operator configures a positive minimum availability threshold, candidates without a measurement are excluded because they cannot demonstrate that requirement.

This distinction is important in a federated network. A successful authenticated connection to a neighbour establishes that the peer was reachable at that time. It does not establish that every service endpoint advertised by that peer is healthy, reachable, or performing correctly. Neighbour liveness must therefore not be copied into `availability_basis_points`.

M6.4 changes the core evidence representation and scoring semantics only. It does not yet add an endpoint probe system, a persistent endpoint-health measurement window, or a public end-to-end provider-selection endpoint. Those require a separately defined observer, sampling policy, freshness limit and evidence provenance. Route signature and immediate-advertiser validation remain the basis for route authenticity and provenance; they are not endpoint-health measurements.


## M6.5 route-provenance adapter and local selection endpoint

M6.5 adds a server-side adapter from the local route cache into the core provider candidate model and exposes `GET /v1/routes/select?service_name=...`.

A route is considered only if its announcement is current and its origin and forwarding signatures verify. A locally originated route is accepted only when its origin matches the configured local node identity. A remotely advertised route is accepted only when the immediate advertiser matches a currently configured peer's peer ID, signature algorithm and public key, and that peer is currently approved with route-import permission. This status and permission check is repeated at selection time, so a route retained in storage cannot remain selectable after the advertiser is suspended or revoked.

The candidate's trust score represents authenticated route provenance and local admission only. It is not a provider reputation, service-quality or performance score. Exact service-name matching supplies the relevance score for this route-resolution endpoint. Endpoint availability and price remain unknown and are not inferred from neighbour liveness or route metadata. With only these current evidence dimensions, the endpoint provides a verified, deterministic eligible-route shortlist; it does not yet claim meaningful performance or commercial differentiation between otherwise eligible routes.

The response includes the signed route announcement, provenance classification and score breakdown. The endpoint reads the local route cache; it does not initiate federated network queries, probe service endpoints, negotiate prices or execute transactions. Those remain separate increments.
