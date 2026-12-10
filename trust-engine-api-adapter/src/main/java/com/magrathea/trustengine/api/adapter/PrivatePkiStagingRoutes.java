package com.magrathea.trustengine.api.adapter;

import com.magrathea.trustengine.application.x509.certificate.enrollment.EnrollPrivateCertificateUseCase;
import com.magrathea.trustengine.application.x509.certificate.enrollment.PrivateCertificateException;
import com.magrathea.trustengine.application.x509.certificate.enrollment.PrivateCertificateLifecycle;
import com.magrathea.trustengine.application.x509.certificate.enrollment.RegisteredCertificate;
import com.magrathea.trustengine.application.x509.certificate.revocation.GenerateCrlResult;
import com.magrathea.trustengine.application.x509.distribution.CertificateChainEncoderPort;
import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationReason;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.math.BigInteger;
import java.net.URI;
import java.security.Principal;
import java.util.Map;
import org.springframework.core.io.buffer.DataBufferLimitException;
import org.springframework.hateoas.MediaTypes;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import org.springframework.web.server.ServerWebInputException;
import reactor.core.publisher.Mono;

/** HTTP adapter for the authenticated staging assembly. */
public final class PrivatePkiStagingRoutes {
    public static final String CERTIFICATES = "/api/staging/v1/certificates";
    public static final String AUTHORITIES = "/api/staging/v1/authorities";
    public static final String CHAIN = CERTIFICATES + "/{issuer}/{serial}/chain";
    public static final String REVOCATION = CERTIFICATES + "/{issuer}/{serial}/revocation";
    public static final String CRL = AUTHORITIES + "/{issuer}/crl";

    private static final MediaType PKCS10 = MediaType.parseMediaType("application/pkcs10");
    private static final MediaType PEM_CHAIN = MediaType.parseMediaType("application/pem-certificate-chain");
    private static final MediaType DER_CRL = MediaType.parseMediaType("application/pkix-crl");

    private final Mono<Operations> initialize;
    private final Mono<Operations> existing;
    private final CertificateChainEncoderPort encoding;

    public PrivatePkiStagingRoutes(Mono<Operations> initialize, Mono<Operations> existing,
            CertificateChainEncoderPort encoding) {
        this.initialize = initialize;
        this.existing = existing;
        this.encoding = encoding;
    }

    public RouterFunction<ServerResponse> router() {
        return RouterFunctions.route().POST(CERTIFICATES, this::enroll).GET(CHAIN, this::chain)
                .POST(REVOCATION, this::revoke).GET(CRL, this::crl)
                .onError(PrivateCertificateException.class, (failure, request) -> error(failure))
                .onError(DataBufferLimitException.class,
                        (failure, request) -> ServerResponse.status(HttpStatus.CONTENT_TOO_LARGE).build())
                .build();
    }

    private Mono<ServerResponse> enroll(ServerRequest request) {
        if (!hasContentType(request, PKCS10)) return unsupportedMediaType();
        return request.bodyToMono(byte[].class).filter(csr -> csr.length > 0)
                .switchIfEmpty(Mono.error(() -> new ServerWebInputException("A PKCS#10 request is required")))
                .flatMap(csr -> authenticatedActor(request).flatMap(actor ->
                        initialize.flatMap(ops -> ops.enrollment().enroll(ops.issuer(), ops.profile(), csr, actor))))
                .flatMap(PrivatePkiStagingRoutes::receipt);
    }

    private Mono<ServerResponse> chain(ServerRequest request) {
        var id = certificateId(request);
        return existing.flatMap(ops -> ops.lifecycle().chain(id)).flatMap(encoding::encodePemBundle)
                .flatMap(body -> ServerResponse.ok().contentType(PEM_CHAIN).bodyValue(body))
                .switchIfEmpty(ServerResponse.notFound().build());
    }

    private Mono<ServerResponse> revoke(ServerRequest request) {
        if (!hasContentType(request, MediaType.APPLICATION_JSON)) return unsupportedMediaType();
        var id = certificateId(request);
        return request.bodyToMono(RevokeRequest.class)
                .filter(command -> command.reason() != null)
                .switchIfEmpty(Mono.error(() -> new ServerWebInputException("A revocation reason is required")))
                .flatMap(command -> authenticatedActor(request).flatMap(actor ->
                        existing.flatMap(ops -> ops.lifecycle().revoke(id, command.reason(), actor))))
                .flatMap(record -> ServerResponse.ok().contentType(MediaTypes.HAL_JSON).bodyValue(Map.of(
                        "reason", record.reason().name(), "revokedAt", record.revocationDate().toString(),
                        "_links", Map.of("crl", link(crlPath(id.issuer()))))))
                .switchIfEmpty(ServerResponse.notFound().build());
    }

    private Mono<ServerResponse> crl(ServerRequest request) {
        var issuer = issuerId(request);
        return existing.flatMap(ops -> ops.lifecycle().crl(issuer))
                .flatMap(result -> switch (result) {
                    case GenerateCrlResult.Success success -> ServerResponse.ok().contentType(DER_CRL)
                            .bodyValue(success.document().derBytes());
                    case GenerateCrlResult.Failure failure -> ServerResponse.status(HttpStatus.SERVICE_UNAVAILABLE).build();
                }).switchIfEmpty(ServerResponse.notFound().build());
    }

    private static Mono<String> authenticatedActor(ServerRequest request) {
        return request.principal().map(Principal::getName)
                .switchIfEmpty(Mono.error(() -> new org.springframework.web.server.ResponseStatusException(HttpStatus.UNAUTHORIZED)));
    }

    private static Mono<ServerResponse> receipt(RegisteredCertificate certificate) {
        var id = certificate.id();
        String resource = CERTIFICATES + "/" + id.issuer().id() + "/" + id.serial();
        String chain = resource + "/chain";
        return ServerResponse.created(URI.create(chain)).contentType(MediaTypes.HAL_JSON).bodyValue(Map.of(
                "issuerId", id.issuer().id().toString(), "serial", id.serial().toString(),
                "certificateProfileId", certificate.certificateProfile().value(),
                "csrProofRevision", certificate.csrProofRevision(),
                "issuerSigningRevision", certificate.signingSelection().profile().revision(),
                "deploymentPolicyId", certificate.signingSelection().policyId().value(),
                "_links", Map.of("self", link(chain), "certificate-chain", link(chain),
                        "revoke", link(resource + "/revocation"), "crl", link(crlPath(id.issuer())))));
    }

    private static String crlPath(CaId issuer) {
        return AUTHORITIES + "/" + issuer.id() + "/crl";
    }

    private static Map<String, String> link(String href) {
        return Map.of("href", href);
    }

    private static CertificateId certificateId(ServerRequest request) {
        var issuer = issuerId(request);
        String serial = request.pathVariable("serial");
        if (!serial.matches("[1-9][0-9]{0,18}")) throw new ServerWebInputException("Invalid certificate serial");
        return CertificateId.of(issuer, new BigInteger(serial));
    }

    private static CaId issuerId(ServerRequest request) {
        try {
            return CaId.fromString(request.pathVariable("issuer"));
        } catch (IllegalArgumentException failure) {
            throw new ServerWebInputException("Invalid authority ID", null, failure);
        }
    }

    private static boolean hasContentType(ServerRequest request, MediaType expected) {
        return request.headers().contentType().filter(expected::includes).isPresent();
    }

    private static Mono<ServerResponse> unsupportedMediaType() {
        return ServerResponse.status(HttpStatus.UNSUPPORTED_MEDIA_TYPE).build();
    }

    private static Mono<ServerResponse> error(PrivateCertificateException failure) {
        var status = switch (failure.reason()) {
            case CERTIFICATE_NOT_FOUND -> HttpStatus.NOT_FOUND;
            case CSR_REJECTED, INVALID_REVOCATION_REASON -> HttpStatus.BAD_REQUEST;
            case CONFLICT -> HttpStatus.CONFLICT;
            case ISSUER_UNAVAILABLE, PROFILE_UNAVAILABLE, REVOCATION_CAPACITY_EXCEEDED, STATE_UNAVAILABLE ->
                    HttpStatus.SERVICE_UNAVAILABLE;
        };
        return ServerResponse.status(status).contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .bodyValue(Map.of("status", status.value(), "title", status.getReasonPhrase(),
                        "detail", failure.reason().name()));
    }

    public record Operations(EnrollPrivateCertificateUseCase enrollment, PrivateCertificateLifecycle lifecycle,
            CaId issuer, CertificateProfileId profile) {}

    private record RevokeRequest(RevocationReason reason) {}
}
