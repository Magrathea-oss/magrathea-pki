# ADR 0021 — Adopt HAL as the authoritative HTTP representation

## Status

Accepted.

Decision lifecycle status: `Accepted` — adopted by the user on 2026-09-30 (decision item "2. hal
link") as the resolution of the representation half of baseline defect D-007.

Implementation status: validated for the private X.509 staging receipts and links. The authenticated container acceptance navigates HAL relations to retrieve the certificate chain, revoke a certificate and read the issuer CRL. The decision still governs the wider API and SPA migration. See [the staging requirements](../../features/platform/private-pki-staging.feature).

## Context

`trust-engine-api-adapter` declares `spring-hateoas` as a dependency and builds proper `Link`
objects (`KmsLinks.self`, `collection`, `generate`, `destroy`, `sign`, `verify`), but it returns
them inside ordinary response records serialized as plain JSON:

- `KeyResponse(String keyId, String algorithm, Set<String> usages, String label, String state,
  String origin, Instant createdAt, List<Link> links)`;
- `KmsKeyHandler.KeyCollectionResponse(List<KeyResponse> keys, List<Link> links)`;
- `KmsKeyHandler.SignatureResponse(String signatureBase64, List<Link> links)` and
  `VerificationResponse(boolean valid, String result, List<Link> links)`;
- `ProfileResponse`, `PolicyResponse` carry the same `List<Link> links` shape.

`ServerResponse.ok().contentType(MediaType.APPLICATION_JSON).bodyValue(response)` therefore
produces a top-level `"links"` array, and `Instant`/`Set` rendering depends on whatever Jackson
configuration the composition root happens to contribute. There is no `RepresentationModel`, no
`@EnableHypermediaSupport`, and no HAL media type anywhere in the module.

The SPA is on the opposite side of the same line: `web-ui/src/api/client.ts` defines
`HalResource { _links?, _embedded? }`, sends `Accept: application/hal+json`, and navigates through
`follow(resource, rel)`; `web-ui/src/api/kms.ts` types responses as `KeyResponse { id … }`,
`KeyCollectionResponse { items … }`, `SignatureResponse { signature … }` and posts `{ content }` /
`{ signature }`. Baseline defect D-007 records both the path mismatch (`keys` vs `/api/kms/keys`,
corrected as an open item) and these payload mismatches.

The consequence is that even after the runtime assembly gap (D-001) is closed, the SPA could not
consume the API: link navigation would find no `_links`, collection rendering would find no
`items`, and neither side's field names would match.

## Decision

1. **HAL is the authoritative HTTP representation for the KMS and X.509 HTTP surface.** Responses
   are `application/hal+json` documents with a `_links` object keyed by link relation, and
   collections nest their entities under `_embedded.<relation>`. The `spring-hateoas` dependency
   already declared by `trust-engine-api-adapter` is the implementing library; a plain `"links"`
   array is not a supported representation.
2. **The Java side is authoritative for entity and request field names.** They derive from the
   application and domain types the adapter maps (`keyId`, `algorithm`, `usages`, `label`, `state`,
   `origin`, `createdAt`; `contentBase64`, `signatureBase64`; `yamlBase64`). The SPA adapts to them;
   the adapter does not rename fields to match a client convenience type.
3. **Relation names are part of the contract.** `KmsLinks` already fixes the relations `self`,
   `collection`, `generate`, `destroy`, `sign`, `verify`; the collection embed key is the existing
   relation name (`keys`, `profiles`). Adding or renaming a relation is a contract change that must
   be reflected in both the adapter link builder and the SPA navigation code.
4. **Actor identity is not part of this decision.** `GenerateKeyRequest.authenticatedCallerIdentity`
   and the `X-Caller-Identity` header remain an unresolved authentication defect (D-001, security
   blocker). Adopting HAL does not authorize carrying caller identity in a request body; the field
   is scheduled for removal into a principal-derived actor once the authentication decision lands,
   and no endpoint may be exposed before that.

## Consequences

- **Adapter migration (production change, RED first).** Responses become HAL: either
  `RepresentationModel` wrappers or `HypermediaHttpMessageWriter`/HAL `ObjectMapper` configuration
  (`@EnableHypermediaSupport(type = HypermediaType.HAL)`), with `Content-Type: application/hal+json`
  and negotiated `Accept`. Because `trust-engine-api-adapter` currently has no test module of its
  own, the migration must start from a Gherkin requirement plus router-level acceptance evidence
  (`RouterFunctions.toWebHandler` + `WebTestClient`), not from a direct JUnit rewrite.
- **SPA migration (client change).** `web-ui/src/api/*` keeps `_links`/`_embedded` and adopts the
  Java field names: `id` → `keyId`, `items` → `_embedded.keys`, `signature` → `signatureBase64`,
  request bodies `content` → `contentBase64`, `signature` → `signatureBase64`. The `follow()`
  helper must read `_links` and resolve the path-only hrefs the adapter emits onto the configured
  base (base resolution itself is fixed by M1 slice 4).
- **Contract drift becomes visible.** With one authoritative representation there is no longer a
  plausible excuse for a client-side type that names fields the server never sends; a mismatch is
  an ordinary failing test rather than a latent integration surprise.
- **Not decided here.** Authentication, the authorization port, persistence, and runtime assembly
  remain open (see the M1 decision register). HAL adoption does not close D-001 and must not be
  read as authorization to expose the endpoints.

## Alternatives Considered

- **Keep the plain-JSON `links` array and make the SPA follow it.** Not selected. It discards the
  `spring-hateoas` dependency the module already declares, leaves link relations as an unnamed
  ad-hoc array, and makes templated links and media types a private invention rather than a
  maintained specification.
- **Make the SPA field names authoritative (`id`, `items`, `content`).** Not selected. The adapter
  projections derive from application/domain types; renaming them to suit a client type inverts the
  dependency direction and would propagate client naming into the bounded contexts.
- **Defer the representation decision until D-001 is assembled.** Not selected. The mismatch is
  independent of whether an endpoint is reachable; leaving it undecided keeps D-007 open and makes
  the assembly slice carry two unresolved contracts at once.

## Related ADRs

- ADR 0019 — React SPA web interface stack (the client that consumes this representation).
- ADR 0020 — issuance serialization delegation (the same "delegate wire formats to a specialized
  adapter" rule applied to DER; HAL adoption applies it to JSON).

## Related Requirements

- `features/platform/web-interface.feature` — `@req-platform-web-interface-003`, `-004` (base
  resolution, already corrected in M1 slice 4), `-005` (error state truthfulness over the API).
- `features/kms/key-lifecycle.feature`, `features/kms/key-signing.feature` — the KMS resources
  whose representations gain HAL links.
- Baseline defects D-001 (runtime assembly, deferred), D-007 (SPA/API contract mismatch —
  representation half resolved by this ADR), and the M1 decision register.

## Evidence

- Baseline: `docs/baselines/BL-PKI-M0-REPRODUCIBLE-BASELINE-20260930-001.md` defect D-007,
  including the runtime probe where every `/api/**` route returned 404.
- Current adapter shape: `trust-engine-api-adapter/src/main/java/com/magrathea/trustengine/api/adapter/KmsKeyHandler.java`
  (inner records at lines 241-266), `KeyResponse.java`, `KmsLinks.java`.
- Current SPA shape: `web-ui/src/api/client.ts` (`HalResource`, `follow`), `web-ui/src/api/kms.ts`.
- Implementation evidence will be appended by the migration slice; until then this ADR is
  `planned` and confers no implementation status.
