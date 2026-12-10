package com.magrathea.bootstrap;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.BodyInserters;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;

/**
 * SPA fallback for the React client-side router.
 *
 * <p>Spring Boot's automatic WebFlux static-resource handling serves the real
 * bundle from {@code classpath:/static/} (index.html, /assets/*.js, ...). This
 * low-precedence router returns {@code index.html} for deep-link routes that
 * have no physical file (e.g. {@code /keys/abc123}), so the React Router can
 * hydrate the view. API ({@code /api/**}) and actuator ({@code /actuator/**})
 * routes are intentionally excluded and handled by their own routers.
 */
@Configuration
public class SpaFallbackConfig {

    @Bean
    @Order(Ordered.LOWEST_PRECEDENCE)
    public RouterFunction<ServerResponse> spaFallback() {
        return RouterFunctions.route(
                SpaFallbackConfig::isSpaRoute,
                request -> {
                    ClassPathResource index = new ClassPathResource("static/index.html");
                    return ServerResponse.ok()
                            .contentType(MediaType.TEXT_HTML)
                            .body(BodyInserters.fromResource(index));
                });
    }

    private static boolean isSpaRoute(ServerRequest request) {
        String path = request.path();
        if (path == null || path.equals("/") || path.equals("/pki") || path.startsWith("/pki/")) {
            return false;
        }
        if (path.startsWith("/api/") || path.startsWith("/actuator/")
                || path.startsWith("/assets/") || path.startsWith("/static/")) {
            return false;
        }
        String segment = path.substring(path.lastIndexOf('/') + 1);
        return !segment.contains(".");
    }
}
