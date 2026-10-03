# Slice Receipt BL-PKI-SPA-BUNDLE-AND-CLIENT-BASE-20260930-001

## Slice identity

- **Slice ID:** `M1-S4-spa-client-base-and-bundle-freshness`
- **Receipt date:** 2026-09-30
- **Parent revision:** `57c0579fa2a804a9f70b5ca3dcee83380c2937bf` (M1 slice 3, README reconciliation)
- **Milestone:** M1 — closes baseline defect **D-006** and the decision-free part of **D-007**
- **Runtime toolchain:** Node v22.23.0, npm 10.9.8, Vite/Vitest 4.1.10, Playwright Chromium; Java 21 (`/usr/lib/jvm/java-21-openjdk`) + Maven 3.9.16 for the packaged runtime probe
- **Ownership:** frontend (`web-ui`) transport layer plus delivery statics. No Java production behavior changed.

## Defects closed

### D-006 — the served SPA bundle was stale

`bootstrap-application/src/main/resources/static` held a bundle committed on 2026-08-18
(`index-q6SOemMa.js`, `index-fkhijsyF.css`) while `web-ui` sources had moved on; nothing in the
build regenerated it, so frontend changes silently did not ship.

**Fix:** `scripts/sync-spa-bundle` builds `web-ui` and replaces the served statics from
`web-ui/dist`; `scripts/verify-spa-bundle-freshness` fails with a per-file hash diff whenever the
two diverge (`--build` rebuilds first). The statics are now the current build
(`index-DpXeyAlz.js`, `index-CzUQO2QD.css`, `index-DpXeyAlz.js.map`, `index.html`).

### D-007 (part) — API base normalization corrupted absolute endpoints

`web-ui/src/api/client.ts` built every request URL as
`` `${apiBase()}${path.replace(/^\/?api\/?/g, '')}`.replace(/\/+/g, '/') ``. Collapsing every `//`
in the *joined* string rewrote the URI scheme: a configured remote endpoint
`https://server.example.test/api/` produced `https:/server.example.test/api/keys`, and a base
without a trailing slash (`http://127.0.0.1:1420/api`) produced `…/apikeys` with no separator.
That violates the declared behavior of `@req-platform-web-interface-003` ("the SPA resolves its API
base to the configured remote server-api endpoint") and `-004` ("… to the local-api endpoint").
The same line carried the `@typescript-eslint/no-explicit-any` error that made `npm run lint` fail
at the M0 baseline.

**Fix:** `joinUrl()` normalizes the base's trailing slash once and strips a caller-supplied `/api/`
prefix without touching URI separators; an href or path that already carries a scheme (or is
protocol-relative) is passed through untouched, which also corrects `follow()` for absolute HAL
hrefs. `window.__MAGRATHEA_API_BASE` is now a declared global instead of a cast, so `npm run lint`
exits 0. `client.ts` itself is also Prettier-clean (the offender list drops from 10 files to 9).

## D-007 (remainder) — explicitly not closed

The remaining SPA↔API mismatches are **decision-blocked**, not implementation-blocked, and were
deliberately left untouched:

- Paths and payload fields still disagree (`web-ui/src/api/kms.ts` requests `keys` with `id` /
  `items` / `content` / `signature`, while `KmsRouter` routes `/api/kms/keys…` and `KeyResponse`
  emits `keyId`, `usages`, `state`, `origin`, `createdAt` and a `links` array; `SignContentRequest`
  expects `contentBase64`).
- `KeyResponse`/`KeyCollectionResponse` are serialized as plain JSON with a `links` field, not HAL
  with `_links`, so the SPA's `HalResource` expectation has no Java counterpart.
- The Java request body carries `authenticatedCallerIdentity` and `DELETE` reads the
  `X-Caller-Identity` header; aligning the SPA to that shape would bake the unauthenticated-actor
  defect into the client.

These need the open **authentication / actor-identity** decision and a **representation** decision
(HAL vs plain JSON, which side is authoritative). Changing either side now would create a contract
nobody approved.

## Verification

| Check | Command | Result |
|---|---|---|
| RED — transport behavior against HEAD | `git show HEAD:web-ui/src/api/client.ts …` then `npm test -- --run src/api/client.test.ts` | exit 1; `Tests 6 failed / 3 passed (9)` — `expected 'https://server.example.test/api/keys' … received 'https:/server.example.test/api/keys'` |
| GREEN — unit suite | `npm test` | exit 0; `Test Files 2 passed`, `Tests 10 passed` |
| Lint gate | `npm run lint` | exit 0 (M0 recorded exit 1 at `client.ts:35:21`) |
| Format offender list | `npx prettier --check src/api/client.ts` | `All matched files use Prettier code style!` |
| Build | `npm run build` | exit 0; `index-DpXeyAlz.js` 251.91 kB, `index-CzUQO2QD.css` 9.63 kB |
| Browser suite | `npm run test:e2e` | exit 0; `4 passed` (SPA load, route map, truthful error state REQ-009, responsive layout REQ-016) |
| Freshness RED | `./scripts/verify-spa-bundle-freshness` (before sync) | exit 1; names `missing in statics: assets/index-DpXeyAlz.js …`, `extra in statics: assets/index-q6SOemMa.js …`, `changed: index.html dist=d1d946f9… static=301f423a…` |
| Freshness GREEN | `./scripts/sync-spa-bundle && ./scripts/verify-spa-bundle-freshness` | exit 0; `PASS: 4 files identical between web-ui/dist and served statics` |
| Runtime probe (packaged jar, Java 21) | `mvn -pl bootstrap-application -am package -DskipTests` then `java -jar … --server.port=<free>` | `/actuator/health` `UP`; `/` served hash `d1d946f9…` equals `web-ui/dist/index.html`; `/assets/index-DpXeyAlz.js` HTTP 200 hash `549aa898…` equals dist; CSS 200; deep links `/keys` and `/keys/abc` 200; index references the fresh asset |
| Java reactor | `mvn -B test -DskipITs=false` | exit 0; `BUILD SUCCESS`, 23 modules `SUCCESS` |
| Unchanged API gap | same probe | `/api/kms/keys` still HTTP 404 — **D-001 is not closed by this slice** |

## Newly registered defects and notes

- **D-017 — Maven incremental resource copying keeps stale siblings.** After the statics were
  replaced, `bootstrap-application/target/classes/static` contained *both* generations
  (`index-q6SOemMa.js` and `index-DpXeyAlz.js`), so a `package` without `clean` ships unreachable
  dead assets inside the jar. `scripts/verify-spa-bundle-freshness` compares
  `web-ui/dist` against `src/main/resources/static`, not against `target/classes` or the packaged
  jar, so it cannot see this. Recommend a `clean`-based packaging path (and/or a jar-level check)
  when M8 fixes the delivery pipeline.
- **D-018 — `npm run format:check` fails on nine pre-existing files** (`package.json`,
  `src/api/x509.ts`, `src/app/AppShell.test.tsx`, `src/features/dashboard/Dashboard.tsx`,
  `src/features/keys/KeyGenerate.tsx`, `src/index.html`, `src/styles/main.css`,
  `tsconfig.app.json`, `tsconfig.node.json`). The format gate is not wired into any verified
  pipeline; only `client.ts` was made compliant in this slice.
- **Probe-method note.** The first runtime probe used port `18080`, which an unrelated local
  service (an S3-style XML endpoint) already owned: the Spring Boot context failed with
  *"Port 18080 was already in use"* while `curl` returned the foreign service's body, producing a
  plausible-looking but invalid probe (`/` hash mismatch, asset 404). Runtime evidence must bind a
  free port *and* assert application identity (actuator health plus the expected asset hash), as
  the retained `runtime-probe-final.txt` does.

## Scope boundary and non-claims

- `@req-platform-web-interface-002`, `-003` and `-004` keep their declared
  `@implemented-and-validated` status and remain **D-002 open items**: they still have no Java
  acceptance runner, and the `client-gui` / `desktop-gui` delivery variants do not exist, so the
  variant-level assertions ("the SPA never falls back to a local API in this variant") are not
  executable yet. What is proven here is base resolution at the transport layer (jsdom unit
  evidence) and SPA loading/navigation in a real browser (Playwright).
- No SPA payload or route was changed; no Java endpoint, DTO, or security behavior was changed; no
  requirement status was promoted or demoted.
- Source maps remain committed in the served statics (1.3 MB). Whether they should ship is an
  open packaging question for M8, not a claim made here.
- D-001 (runtime API absent) is unchanged and blocked on the authentication and representation
  decisions described above.

## Evidence bundle

Directory `docs/baselines/evidence/M1-S4-spa-client-base-and-bundle/` (SHA-256 in
`manifest-sha256.txt`): `vitest-red.log`, `vitest-green.log`, `playwright-final.log`,
`spa-freshness-red.log`, `spa-sync-final.log`, `spa-freshness-final.log`,
`runtime-probe-final.txt`, `full-reactor-after-frontend.filtered.log`.
