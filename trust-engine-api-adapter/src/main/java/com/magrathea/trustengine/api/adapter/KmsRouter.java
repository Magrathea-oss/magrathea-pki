package com.magrathea.trustengine.api.adapter;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.hateoas.MediaTypes;
import org.springframework.hateoas.config.EnableHypermediaSupport;
import org.springframework.hateoas.config.EnableHypermediaSupport.HypermediaType;
import org.springframework.hateoas.support.WebStack;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.server.RequestPredicates;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;
import org.springframework.web.reactive.function.server.ServerResponse;

/**
 * Spring WebFlux functional routing configuration for KMS key-management endpoints.
 *
 * <p>Defines a {@code RouterFunction<ServerResponse>} bean that routes requests to
 * {@link KmsKeyHandler} methods using the functional programming model (no {@code @Controller}).
 *
 * <p>Traceability: UC-KMS-GENERATE, UC-KMS-LIST, UC-KMS-GET, UC-KMS-DESTROY,
 * UC-KMS-SIGN, UC-KMS-VERIFY-CONTENT.
 */
@Configuration
@EnableHypermediaSupport(type = HypermediaType.HAL, stacks = WebStack.WEBFLUX)
public class KmsRouter {

    @Bean
    public RouterFunction<ServerResponse> kmsRoute(KmsKeyHandler handler) {
        return RouterFunctions
                .route(RequestPredicates.POST("/api/kms/keys")
                        .and(RequestPredicates.accept(MediaType.APPLICATION_JSON, MediaTypes.HAL_JSON)),
                        handler::generateKey)
                .andRoute(RequestPredicates.GET(KmsLinks.KEY_BASE_PROFILES_PATH),
                        handler::listKeyBaseProfiles)
                .andRoute(RequestPredicates.GET("/api/kms/keys"),
                        handler::listKeys)
                .andRoute(RequestPredicates.GET("/api/kms/keys/{keyId}"),
                        handler::getKey)
                .andRoute(RequestPredicates.DELETE("/api/kms/keys/{keyId}"),
                        handler::destroyKey)
                .andRoute(RequestPredicates.POST("/api/kms/keys/{keyId}/sign")
                        .and(RequestPredicates.accept(MediaType.APPLICATION_JSON)),
                        handler::signContent)
                .andRoute(RequestPredicates.POST("/api/kms/keys/{keyId}/verify")
                        .and(RequestPredicates.accept(MediaType.APPLICATION_JSON)),
                        handler::verifyContent);
    }
}
