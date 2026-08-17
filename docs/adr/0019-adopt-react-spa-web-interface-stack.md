# ADR 0019 — Adopt the React SPA web interface stack

## Status

Accepted.

Decision lifecycle status: `Accepted`.

Implementation status: planned — this is an accepted design decision. The React 19 SPA stack is not yet implemented; the current `web-ui/` scaffold remains a minimal vanilla TypeScript + Vite SPA.

## Context

The shared web interface is currently scaffolded at `web-ui/` as a minimal vanilla TypeScript + Vite SPA: TypeScript `~5.7.0`, Vite `^6.1.0`, a hand-rolled `router.ts`, and no React, no testing framework, and no routing library.

Delivery-variant scenarios 006–008 in `features/platform/product-delivery-variants.feature` (`REQ-PLATFORM-PRODUCT-DELIVERY-006..008`) are `@implemented-and-validated` and establish the deployment modes:

1. `server-web` serves the shared web UI and its static assets.
2. `client-gui` calls the remote `server-api`.
3. `desktop-gui` runs root CA and CVC administration against a local `local-api`.

The new feature `features/platform/web-interface.feature` (`REQ-PLATFORM-WEB-INTERFACE-001..023`) extends those delivery variants. It fixes one shared SPA stack (React 19 + TypeScript + Vite + Vitest + react-router-dom), HATEOAS-driven pages, truthful page states, accessibility, bearer credential exchange, responsive layouts, and the key/profile/policy screens. Without a single accepted stack, the delivery variants would diverge in implementation and the web scenarios could not be validated consistently.

## Decision

The shared web interface is a **React 19 + TypeScript + Vite + Vitest + react-router-dom** single-page application.

* The JS stack is adopted from `magrathea/git/frontend`.
* The behavioral template — HAL/HATEOAS client, bearer auth, router, feature views, truthful loading/empty/error/offline/truncated states, accessibility (axe/ARIA/keyboard), responsive 360/768/1440 — is adopted from `magrathea/git/graphical-web-frontend`.

Deployment modes:

* `server-web` serves the SPA and its static assets.
* `client-gui` resolves the remote `server-api` endpoint.
* `desktop-gui` resolves the `local-api` endpoint.

Pages are reached through HAL/HATEOAS `_links` from the API root; the SPA never hard-codes resource paths.

This ADR records the design decision only. The React migration is not implemented; `web-ui/` remains vanilla TypeScript + Vite until the migration slices land.

## Consequences

* `server-web` serves the SPA and its static assets.
* `client-gui` resolves the remote `server-api` endpoint.
* `desktop-gui` resolves the local `local-api` endpoint.
* Pages are HATEOAS-driven from the API root `_links`; a missing `_links` relation removes the corresponding route from navigation.
* Feature statuses per `features/platform/web-interface.feature`:
  * `REQ-PLATFORM-WEB-INTERFACE-002..004` are `@implemented-and-validated` (existing delivery-variant behavior).
  * `REQ-PLATFORM-WEB-INTERFACE-001`, `005`, `006`, `017`–`023` are `@partial`.
  * `REQ-PLATFORM-WEB-INTERFACE-007`–`016` are `@absent`.
* The `web-ui/` scaffold must migrate from vanilla TypeScript + Vite to the React 19 stack. Until then, the React-specific scenarios remain partial or absent.

## Related ADRs

* [ADR 0006](0006-separate-kms-and-certificate-contexts-from-product-deployment.md) — product families and delivery variants; this ADR fixes the shared web interface stack for those variants.
* [ADR 0007](0007-sequence-kms-custody-adapters-by-assurance-profile.md) — custody boundaries remain KMS-internal; the web interface delegates only through the API boundaries.
* [ADR 0018](0018-consolidate-csr-parsing-behind-wired-port.md) — boundary-consolidation precedent: wire one authoritative path instead of parallel implementations.

## Related Requirements

* `REQ-PLATFORM-WEB-INTERFACE-001`..`023` (`features/platform/web-interface.feature`)
* `REQ-PLATFORM-PRODUCT-DELIVERY-006`..`008` (`features/platform/product-delivery-variants.feature`)
