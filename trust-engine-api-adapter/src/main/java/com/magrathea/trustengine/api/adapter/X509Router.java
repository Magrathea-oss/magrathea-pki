package com.magrathea.trustengine.api.adapter;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.server.RequestPredicates;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;
import org.springframework.web.reactive.function.server.ServerResponse;

/**
 * Spring WebFlux functional routing configuration for X.509 endpoints.
 *
 * <p>Defines a {@code RouterFunction<ServerResponse>} bean that routes requests to
 * {@link CertificateProfileHandler} and {@link DeploymentPolicyHandler} methods using the
 * functional programming model (no {@code @Controller}).
 *
 * <p>Traceability: UC-X509-PROFILE-ADMIT, UC-X509-PROFILE-LIST, UC-X509-PROFILE-GET,
 * UC-X509-DEPLOYMENT-POLICY.
 */
@Configuration
public class X509Router {

    @Bean
    public RouterFunction<ServerResponse> certificateProfileRoute(CertificateProfileHandler handler) {
        return RouterFunctions
                .route(RequestPredicates.POST("/api/x509/profiles")
                        .and(RequestPredicates.accept(MediaType.APPLICATION_JSON)),
                        handler::admitProfile)
                .andRoute(RequestPredicates.GET("/api/x509/profiles/{profileId}"),
                        handler::getProfile)
                .andRoute(RequestPredicates.GET("/api/x509/profiles"),
                        handler::listProfiles);
    }

    @Bean
    public RouterFunction<ServerResponse> deploymentPolicyRoute(DeploymentPolicyHandler handler) {
        return RouterFunctions
                .route(RequestPredicates.POST("/api/x509/deployment-policies")
                        .and(RequestPredicates.accept(MediaType.APPLICATION_JSON)),
                        handler::evaluateDeploymentPolicy);
    }
}
