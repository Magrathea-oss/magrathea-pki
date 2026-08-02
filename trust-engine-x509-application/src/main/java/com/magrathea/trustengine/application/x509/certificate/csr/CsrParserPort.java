package com.magrathea.trustengine.application.x509.certificate.csr;

import com.magrathea.trustengine.x509.certificate.csr.CsrParseRequest;
import com.magrathea.trustengine.x509.certificate.csr.CsrParseResult;

import reactor.core.publisher.Mono;

/**
 * Port for parsing and verifying a PKCS#10 CSR using an infrastructure adapter.
 *
 * <p>Combines DER parsing and Proof-Of-Possession (POP) signature verification
 * into a single port. The implementation uses BouncyCastle
 * {@code PKCS10CertificationRequest} for DER parsing and JDK
 * {@code Signature} for POP verification.
 *
 * <p>Traceability: ADR 0016 §5 — serialization delegation to infrastructure.
 */
public interface CsrParserPort {

    /**
     * Parse the given CSR raw bytes and verify the POP signature.
     *
     * @param request the CSR parse request containing raw PEM or DER bytes
     * @return the parse result with subject, public key, and POP verification status
     */
    Mono<CsrParseResult> parseAndVerify(CsrParseRequest request);
}
