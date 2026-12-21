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


## M6.6 persistent endpoint-health evidence

M6.6 adds a persistent SQLite observation store and connects its summaries to the existing route selector. Health is keyed by the exact tuple of route ID, origin ID and endpoint URL, so observations for an old endpoint cannot be applied after a route changes its endpoint.

An operator-controlled observer submits a result to `POST /v1/admin/endpoint-health/observations`. The request identifies the service, route ID and origin ID, and reports success/failure plus latency for a successful observation. It does not submit a URL. The server resolves the active signed route from its local cache, re-verifies route signatures and current advertiser approval/import permission, and takes the endpoint from that signed route. The endpoint is therefore bound to the route identity and cannot be chosen arbitrarily by the reporting client.

The endpoint requires the configured operator bearer token. The reporting observer must be a locally trusted probe process or monitoring harness; provider-supplied health claims are not accepted through the public route announcement protocol. This increment provides durable evidence ingestion and scoring integration. It does not yet run outbound network probes itself or claim that an operator-submitted result was independently verified by this server. The probe runner and its outbound-network policy remain a separate implementation step.

Availability is calculated over a rolling 24-hour window. At least three observations are required, and the newest observation must be no older than five minutes. Otherwise availability remains unknown and the selector preserves M6.4's neutral treatment of missing availability. Observations are retained for seven days. Successful observations require a latency measurement; failed observations do not contribute a latency value. The summary also exposes sample count, success count, latest observation time and average successful latency. Samples for the same route and endpoint must be at least ten seconds apart to prevent a burst of reports from manufacturing a measurement window. The resulting ratio is an observed probe-success rate, not a guarantee of future uptime or a substitute for a defined service-level agreement.

`GET /v1/routes/select` now includes the health summary and passes a measured availability value to the existing selector when one is available. Peer-neighbour liveness remains completely separate. No route announcement, descriptor or peer status is modified by health observations.


## M6.7 controlled HTTPS endpoint probing

M6.7 adds an operator-triggered probe endpoint: `POST /v1/admin/routes/probe`. The request identifies a service name, route ID and origin ID. The server resolves the active route from its local signed route cache and rechecks signature validity, immediate-advertiser identity, peer approval and route-import permission before attempting a probe.

Outbound probing is disabled unless `ENDPOINT_PROBE_ALLOWED_HOSTS` is configured as a comma-separated list of exact hostnames. Only HTTPS on port 443 is supported. IP-literal URLs, embedded credentials, unlisted hostnames and redirects are rejected or treated as unsuccessful probes. DNS answers containing any non-public address are rejected. The probe connects directly to the selected resolved socket address, preserving the original hostname for TLS certificate validation and SNI, so it does not perform a second DNS lookup when connecting. The client uses public WebPKI roots, a five-second timeout and a bounded HTTP status-line read. Only HTTP 2xx responses count as successful probes.

The probe result is recorded against the signed route's exact route ID, origin ID and endpoint. A failed network/TLS/HTTP probe records a failed observation; a policy rejection does not create a health sample. The existing minimum observation count, ten-second sample interval, 24-hour window and five-minute freshness limit continue to apply.

This is a controlled first probe implementation, not a general-purpose URL fetcher. The hostname allowlist is an operator security boundary and should contain only service hosts the node is explicitly permitted to contact. The probe sends an HTTP GET to the route's advertised path; services that do not support GET health checks will need a future configurable health-check method/path or protocol-specific probe adapter. Scheduled background probing and per-host concurrency controls are not included in this increment.


## M6.8 federated provider selection

M6.8 adds `GET /v1/routes/select/federated?service_name=...&limit=...`. Unlike the local-cache-only `/v1/routes/select`, this endpoint explicitly performs a federated lookup before ranking. It queries eligible active neighbours even when the local cache already contains candidates, merges newly received signed route envelopes into the local route store under the existing authenticated import checks, then applies the same provenance verification, current advertiser approval/import-permission checks, route-bound health evidence and deterministic provider ranking.

The response contains the ranked selection plus federated resolution metadata: resolved route count, partial-result status, neighbour errors, responder identity and request ID. A partial resolution can still return eligible providers; clients must inspect `resolution_partial` and `neighbour_errors` rather than treating an incomplete result as exhaustive. The endpoint requires `NODE_ID`, `NODE_PRIVATE_KEY_PATH` and `PEER_TLS_TRUST_ROOTS_PATH`. The existing `/v1/routes/select` remains local-cache-only, and the existing `/v1/routes/resolve/federated` retains its cache-first behavior.

Selection still ranks only routes that pass current provenance and admission checks. Unknown or stale endpoint health remains unknown and is not treated as zero availability. Price remains unmeasured and neutral. Neighbour liveness is used only to decide which peers can be queried; it is not used as a provider endpoint-health score.
