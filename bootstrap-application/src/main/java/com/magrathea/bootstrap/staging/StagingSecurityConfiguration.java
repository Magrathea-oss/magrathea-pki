package com.magrathea.bootstrap.staging;

import static com.magrathea.trustengine.api.adapter.PrivatePkiStagingRoutes.CERTIFICATES;
import static com.magrathea.trustengine.api.adapter.PrivatePkiStagingRoutes.CHAIN;
import static com.magrathea.trustengine.api.adapter.PrivatePkiStagingRoutes.CRL;
import static com.magrathea.trustengine.api.adapter.PrivatePkiStagingRoutes.REVOCATION;
import static com.magrathea.bootstrap.staging.PrivateCaConsoleRoutes.AUDIT;
import static com.magrathea.bootstrap.staging.PrivateCaConsoleRoutes.SESSION;
import static org.springframework.security.config.Customizer.withDefaults;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.core.userdetails.MapReactiveUserDetailsService;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.security.web.server.context.NoOpServerSecurityContextRepository;

/** Staging authentication and authorization for the dedicated private PKI HTTP surface. */
@Configuration(proxyBeanMethods = false)
@Profile({"private-pki-staging", "private-pki-software"})
@EnableWebFluxSecurity
class StagingSecurityConfiguration {
    @Bean
    SecurityWebFilterChain stagingSecurity(ServerHttpSecurity http, Environment environment) {
        if (!environment.getProperty("server.ssl.enabled", Boolean.class, false)) {
            throw new IllegalStateException("Private PKI staging requires HTTPS");
        }
        // Mutations consume only explicit, non-simple content types in the staging router.
        return http.securityContextRepository(NoOpServerSecurityContextRepository.getInstance())
                .requestCache(ServerHttpSecurity.RequestCacheSpec::disable)
                .csrf(ServerHttpSecurity.CsrfSpec::disable)
                .httpBasic(withDefaults())
                .authorizeExchange(exchange -> exchange
                        .pathMatchers(HttpMethod.GET, "/actuator/health", "/pki", "/pki/",
                                "/pki/index.html", "/pki/assets/**").permitAll()
                        .pathMatchers(HttpMethod.POST, CERTIFICATES, REVOCATION).hasRole("OPERATOR")
                        .pathMatchers(HttpMethod.GET, AUDIT).hasRole("OPERATOR")
                        .pathMatchers(HttpMethod.GET, CERTIFICATES, CHAIN, CRL, SESSION).hasAnyRole("OPERATOR", "READER")
                        .anyExchange().denyAll())
                .build();
    }

    @Bean
    BCryptPasswordEncoder stagingPasswordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    MapReactiveUserDetailsService stagingIdentities(Environment environment) {
        String operator = property(environment, "operator-username");
        String reader = property(environment, "reader-username");
        if (operator.equals(reader)) throw new IllegalStateException("Staging identities must be distinct");
        return new MapReactiveUserDetailsService(
                User.withUsername(operator).password(passwordHash(environment, "operator")).roles("OPERATOR").build(),
                User.withUsername(reader).password(passwordHash(environment, "reader")).roles("READER").build());
    }

    private static String passwordHash(Environment environment, String role) {
        String hash = property(environment, role + "-password-hash");
        if (!hash.matches("\\$2[aby]\\$(1[0-4])\\$[./A-Za-z0-9]{53}")) {
            throw new IllegalStateException("Staging identity must have a BCrypt hash with a cost from 10 to 14");
        }
        return hash;
    }

    private static String property(Environment environment, String key) {
        return environment.getRequiredProperty("magrathea.staging." + key);
    }
}
