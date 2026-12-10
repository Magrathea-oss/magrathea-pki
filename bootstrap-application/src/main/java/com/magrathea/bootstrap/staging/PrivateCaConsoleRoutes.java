package com.magrathea.bootstrap.staging;

import static com.magrathea.trustengine.api.adapter.PrivatePkiStagingRoutes.AUTHORITIES;
import static com.magrathea.trustengine.api.adapter.PrivatePkiStagingRoutes.CERTIFICATES;

import com.magrathea.trustengine.application.x509.console.PrivateCaConsoleQueries;
import com.magrathea.trustengine.application.x509.console.PrivateCaConsoleQueries.AuditEntry;
import com.magrathea.trustengine.application.x509.console.PrivateCaConsoleQueries.Certificate;
import com.magrathea.trustengine.application.x509.console.PrivateCaConsoleQueries.Page;
import java.io.IOException;
import java.net.URI;
import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Function;
import org.springframework.core.io.ClassPathResource;
import org.springframework.hateoas.MediaTypes;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.web.reactive.function.BodyInserters;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import org.springframework.web.server.ServerWebInputException;
import reactor.core.publisher.Mono;

/** Web adapter for the private CA workspace and its read models. */
final class PrivateCaConsoleRoutes {
    static final String SESSION = "/api/staging/v1/console/session";
    static final String AUDIT = "/api/staging/v1/console/audit";

    private final PrivateCaConsoleQueries queries;

    PrivateCaConsoleRoutes(PrivateCaConsoleQueries queries) {
        this.queries = queries;
    }

    RouterFunction<ServerResponse> router() {
        return RouterFunctions.route()
                .GET("/pki", request -> ServerResponse.permanentRedirect(URI.create("/pki/")).build())
                .GET("/pki/", request -> ServerResponse.ok().contentType(MediaType.TEXT_HTML)
                        .body(BodyInserters.fromResource(new ClassPathResource("static/pki/index.html"))))
                .GET(SESSION, this::session)
                .GET(CERTIFICATES, request -> queries.certificates(cursor(request))
                        .flatMap(result -> page(CERTIFICATES, "certificates", result, this::certificate)))
                .GET(AUDIT, request -> queries.audit(cursor(request))
                        .flatMap(result -> page(AUDIT, "entries", result, this::auditEntry)))
                .onError(error -> error instanceof SQLException || error instanceof IOException,
                        (error, request) -> ServerResponse.status(HttpStatus.SERVICE_UNAVAILABLE).build())
                .build();
    }

    private Mono<ServerResponse> session(ServerRequest request) {
        return request.principal().ofType(Authentication.class)
                .flatMap(auth -> ServerResponse.ok().contentType(MediaType.APPLICATION_JSON).bodyValue(Map.of(
                        "actor", auth.getName(),
                        "operator", auth.getAuthorities().stream()
                                .anyMatch(authority -> "ROLE_OPERATOR".equals(authority.getAuthority())))))
                .switchIfEmpty(ServerResponse.status(HttpStatus.UNAUTHORIZED).build());
    }

    private static long cursor(ServerRequest request) {
        return request.queryParam("through").map(raw -> {
            if (!raw.matches("[1-9][0-9]{0,18}")) throw new ServerWebInputException("Invalid page cursor");
            try {
                return Long.parseLong(raw);
            } catch (NumberFormatException failure) {
                throw new ServerWebInputException("Invalid page cursor", null, failure);
            }
        }).orElse(Long.MAX_VALUE);
    }

    private static <T> Mono<ServerResponse> page(String path, String collection, Page<T> page,
            Function<T, Map<String, ?>> encode) {
        var links = new LinkedHashMap<String, Map<String, String>>();
        links.put("first", link(path));
        page.next().ifPresent(cursor -> links.put("next", link(path + "?through=" + cursor)));
        return ServerResponse.ok().contentType(MediaTypes.HAL_JSON).bodyValue(Map.of(
                "_embedded", Map.of(collection, page.entries().stream().map(encode).toList()),
                "_links", links));
    }

    private Map<String, ?> certificate(Certificate certificate) {
        var issuer = certificate.id().issuer().id().toString();
        var serial = certificate.id().serial().toString();
        String resource = CERTIFICATES + "/" + issuer + "/" + serial;
        var body = new LinkedHashMap<String, Object>(Map.of(
                "issuerId", issuer, "serial", serial, "subject", certificate.subject(),
                "certificateProfileId", certificate.profile().value(),
                "validFrom", certificate.validFrom().toString(), "validUntil", certificate.validUntil().toString(),
                "_links", Map.of("certificate-chain", link(resource + "/chain"),
                        "revoke", link(resource + "/revocation"), "crl", link(AUTHORITIES + "/" + issuer + "/crl"))));
        certificate.revocation().ifPresent(revocation -> body.put("revocation", Map.of(
                "reason", revocation.reason().name(), "revokedAt", revocation.at().toString())));
        return body;
    }

    private Map<String, ?> auditEntry(AuditEntry entry) {
        return Map.of("issuerId", entry.id().issuer().id().toString(), "serial", entry.id().serial().toString(),
                "operation", entry.operation().name(), "actor", entry.actor(), "occurredAt", entry.at().toString());
    }

    private static Map<String, String> link(String href) {
        return Map.of("href", href);
    }
}
