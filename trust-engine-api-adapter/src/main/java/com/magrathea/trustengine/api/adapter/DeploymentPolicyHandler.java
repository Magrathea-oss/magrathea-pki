package com.magrathea.trustengine.api.adapter;

import com.magrathea.trustengine.application.x509.deployment.policy.EvaluateDeploymentPolicyCommand;
import com.magrathea.trustengine.application.x509.deployment.policy.EvaluateDeploymentPolicyUseCase;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import org.springframework.hateoas.Link;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.Mono;

/**
 * Functional WebFlux handler for X.509 deployment policy REST endpoints.
 *
 * <p>Implements the {@code extract -> delegate -> response} adapter pattern.
 * All handlers accept {@code ServerRequest} and return {@code Mono<ServerResponse>}.
 *
 * <p>Traceability: UC-X509-DEPLOYMENT-POLICY.
 */
public final class DeploymentPolicyHandler {

    private final EvaluateDeploymentPolicyUseCase evaluateUseCase;

    public DeploymentPolicyHandler(EvaluateDeploymentPolicyUseCase evaluateUseCase) {
        this.evaluateUseCase = evaluateUseCase;
    }

    /** POST /api/x509/deployment-policies — Evaluate a deployment policy. */
    public Mono<ServerResponse> evaluateDeploymentPolicy(ServerRequest request) {
        return request.bodyToMono(EvaluatePolicyRequest.class)
                .flatMap(body -> {
                    final EvaluateDeploymentPolicyCommand command;
                    try {
                        byte[] policyYamlBytes = Base64.getDecoder().decode(body.policyYamlBase64());
                        CertificateProfileId profileId = new CertificateProfileId(body.profileId());
                        Instant evaluationInstant = body.evaluationInstant() != null
                                ? Instant.parse(body.evaluationInstant())
                                : Instant.now();
                        command = new EvaluateDeploymentPolicyCommand(
                                policyYamlBytes, profileId, evaluationInstant);
                    } catch (IllegalArgumentException e) {
                        return Mono.error(new ResponseStatusException(
                                HttpStatus.BAD_REQUEST, e.getMessage(), e));
                    }
                    return evaluateUseCase.evaluate(command)
                            .flatMap(result -> {
                                List<Link> links = X509Links.forDeploymentPolicyEvaluation();
                                PolicyResponse response = PolicyResponse.fromResult(result, links);
                                return ServerResponse.ok()
                                        .contentType(MediaType.APPLICATION_JSON)
                                        .bodyValue(response);
                            })
                            .onErrorMap(IllegalArgumentException.class, e -> new ResponseStatusException(
                                    HttpStatus.BAD_REQUEST, e.getMessage(), e))
                            .onErrorMap(e -> e instanceof ResponseStatusException
                                    ? e
                                    : new ResponseStatusException(
                                            HttpStatus.UNPROCESSABLE_ENTITY, e.getMessage(), e));
                })
                .switchIfEmpty(Mono.error(new ResponseStatusException(
                        HttpStatus.BAD_REQUEST, "Request body required")));
    }

    // ---- Request body record ----

    /** Request body for evaluating a deployment policy. */
    public record EvaluatePolicyRequest(
            String policyYamlBase64,
            String profileId,
            String evaluationInstant) {
    }
}
