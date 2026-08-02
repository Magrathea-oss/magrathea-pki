package com.magrathea.trustengine.x509.csr;

/**
 * Pure data carrier for a CSR parsing result.
 * Carries the extracted subject, public key DER bytes, and PoP verification
 * status for delegation back to the caller.
 *
 * // @TODO: replace with proper FORMAT parser/encoder
 */
public record CsrParseResult(
        String subject,
        byte[] subjectPublicKeyInfoDer,
        boolean popVerified) {
}
