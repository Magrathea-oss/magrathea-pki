package com.magrathea.trustengine.x509.csr;

/**
 * Pure data carrier for a CSR parsing request.
 * Carries raw PEM or DER bytes for delegation to a CSR parser adapter.
 *
 * // @TODO: replace with proper FORMAT parser/encoder
 */
public record CsrParseRequest(
        byte[] rawBytes) {
}
