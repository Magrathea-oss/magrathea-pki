package com.magrathea.trustengine.api.adapter;

import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.signing.ContentVerificationResult;
import com.magrathea.trustengine.application.kms.destruction.DestroyKeyCommand;
import com.magrathea.trustengine.application.kms.destruction.DestroyKeyUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyResult;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.KeyNotUsableException;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUsageDeniedException;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.signing.SignContentUseCase;
import com.magrathea.trustengine.application.kms.signing.VerifyContentUseCase;
import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.springframework.hateoas.Link;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.Mono;

/**
 * Functional WebFlux handler for KMS key-management REST endpoints.
 *
 * <p>Implements the {@code extract -> delegate -> response} adapter pattern.
 * All handlers accept {@code ServerRequest} and return {@code Mono<ServerResponse>}.
 *
 * <p>Traceability: UC-KMS-GENERATE, UC-KMS-LIST, UC-KMS-GET, UC-KMS-DESTROY,
 * UC-KMS-SIGN, UC-KMS-VERIFY-CONTENT.
 */
public final class KmsKeyHandler {

    private final GenerateKeyUseCase generateKeyUseCase;
    private final DestroyKeyUseCase destroyKeyUseCase;
    private final SignContentUseCase signContentUseCase;
    private final VerifyContentUseCase verifyContentUseCase;
    private final RecoverableKeyCustodyPort keyCustodyPort;

    public KmsKeyHandler(
            GenerateKeyUseCase generateKeyUseCase,
            DestroyKeyUseCase destroyKeyUseCase,
            SignContentUseCase signContentUseCase,
            VerifyContentUseCase verifyContentUseCase,
            RecoverableKeyCustodyPort keyCustodyPort) {
        this.generateKeyUseCase = generateKeyUseCase;
        this.destroyKeyUseCase = destroyKeyUseCase;
        this.signContentUseCase = signContentUseCase;
        this.verifyContentUseCase = verifyContentUseCase;
        this.keyCustodyPort = keyCustodyPort;
    }

    /** POST /api/kms/keys — Generate a new key. */
    public Mono<ServerResponse> generateKey(ServerRequest request) {
        return request.bodyToMono(GenerateKeyRequest.class)
                .flatMap(body -> {
                    try {
                        KmsKeyAlgorithm algorithm = KmsKeyAlgorithm.findByWireToken(body.algorithm())
                                .orElseThrow(() -> new IllegalArgumentException(
                                        "Unknown algorithm: " + body.algorithm()));
                        Set<KmsKeyUsage> usages = body.usages() != null
                                ? body.usages().stream()
                                        .map(u -> KmsKeyUsage.findByWireToken(u)
                                                .orElseThrow(() -> new IllegalArgumentException(
                                                        "Unknown usage: " + u)))
                                        .collect(java.util.stream.Collectors.toSet())
                                : Collections.emptySet();
                        GenerateKeyCommand command = new GenerateKeyCommand(
                                body.authenticatedCallerIdentity(),
                                algorithm,
                                usages,
                                body.label() != null ? body.label() : "");
                        GenerateKeyResult result = generateKeyUseCase.generate(command);
                        List<Link> links = KmsLinks.forGeneratedKey(result.keyHandle());
                        KeyResponse response = KeyResponse.fromMetadata(
                                result.keyHandle(), result.metadata(), links);
                        return ServerResponse.status(HttpStatus.CREATED)
                                .contentType(MediaType.APPLICATION_JSON)
                                .bodyValue(response);
                    } catch (Exception e) {
                        return Mono.error(new ResponseStatusException(
                                HttpStatus.UNPROCESSABLE_ENTITY, e.getMessage(), e));
                    }
                })
                .switchIfEmpty(Mono.error(new ResponseStatusException(
                        HttpStatus.BAD_REQUEST, "Request body required")));
    }

    /** GET /api/kms/keys — List all keys. */
    public Mono<ServerResponse> listKeys(ServerRequest request) {
        try {
            List<RecoveredCustodiedKey> allKeys = keyCustodyPort.recoverAllCommitted();
            List<Link> collectionLinks = KmsLinks.forKeyCollection();
            List<KeyResponse> responses = allKeys.stream()
                    .map(recovered -> KeyResponse.fromMetadata(
                            recovered.keyHandle(),
                            recovered.metadata(),
                            List.of(KmsLinks.self(recovered.keyHandle()))))
                    .toList();
            KeyCollectionResponse collection = new KeyCollectionResponse(responses, collectionLinks);
            return ServerResponse.ok()
                    .contentType(MediaType.APPLICATION_JSON)
                    .bodyValue(collection);
        } catch (Exception e) {
            return Mono.error(new ResponseStatusException(
                    HttpStatus.INTERNAL_SERVER_ERROR, e.getMessage(), e));
        }
    }

    /** GET /api/kms/keys/{keyId} — Get key by ID. */
    public Mono<ServerResponse> getKey(ServerRequest request) {
        String keyId = request.pathVariable("keyId");
        try {
            KeyHandle keyHandle = new KeyHandle(keyId);
            RecoveredCustodiedKey recovered = keyCustodyPort.recoverCommitted(keyHandle);
            List<Link> links = KmsLinks.forSingleKey(keyHandle);
            KeyResponse response = KeyResponse.fromMetadata(
                    recovered.keyHandle(), recovered.metadata(), links);
            return ServerResponse.ok()
                    .contentType(MediaType.APPLICATION_JSON)
                    .bodyValue(response);
        } catch (Exception e) {
            return Mono.error(new ResponseStatusException(
                    HttpStatus.NOT_FOUND, "Key not found: " + keyId, e));
        }
    }

    /** DELETE /api/kms/keys/{keyId} — Destroy a key. */
    public Mono<ServerResponse> destroyKey(ServerRequest request) {
        String keyId = request.pathVariable("keyId");
        String callerIdentity = request.headers().header("X-Caller-Identity")
                .stream()
                .findFirst()
                .orElse("anonymous");
        if (callerIdentity.isBlank()) {
            callerIdentity = "anonymous";
        }
        try {
            KeyHandle keyHandle = new KeyHandle(keyId);
            DestructionOperationId operationId = new DestructionOperationId(
                    UUID.randomUUID().toString());
            DestroyKeyCommand command = new DestroyKeyCommand(
                    callerIdentity, keyHandle, operationId);
            destroyKeyUseCase.destroy(command);
            return ServerResponse.noContent().build();
        } catch (IllegalArgumentException e) {
            return Mono.error(new ResponseStatusException(
                    HttpStatus.NOT_FOUND, "Key not found: " + keyId, e));
        } catch (com.magrathea.trustengine.application.kms.lifecycle.KeyAlreadyDestroyedException e) {
            return Mono.error(new ResponseStatusException(
                    HttpStatus.CONFLICT, e.getMessage(), e));
        } catch (Exception e) {
            return Mono.error(new ResponseStatusException(
                    HttpStatus.INTERNAL_SERVER_ERROR, e.getMessage(), e));
        }
    }

    /** POST /api/kms/keys/{keyId}/sign — Sign content. */
    public Mono<ServerResponse> signContent(ServerRequest request) {
        String keyId = request.pathVariable("keyId");
        return request.bodyToMono(SignContentRequest.class)
                .flatMap(body -> {
                    try {
                        KeyHandle keyHandle = new KeyHandle(keyId);
                        byte[] content = Base64.getDecoder().decode(body.contentBase64());
                        byte[] signature = signContentUseCase.signContent(
                                keyHandle,
                                ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                                content);
                        List<Link> links = KmsLinks.forSignOperation(keyHandle);
                        SignatureResponse response = new SignatureResponse(
                                Base64.getEncoder().encodeToString(signature), links);
                        return ServerResponse.ok()
                                .contentType(MediaType.APPLICATION_JSON)
                                .bodyValue(response);
                    } catch (KeyNotUsableException | KeyUsageDeniedException e) {
                        return Mono.error(new ResponseStatusException(
                                HttpStatus.UNPROCESSABLE_ENTITY, e.getMessage(), e));
                    } catch (IllegalArgumentException e) {
                        return Mono.error(new ResponseStatusException(
                                HttpStatus.BAD_REQUEST, e.getMessage(), e));
                    } catch (Exception e) {
                        return Mono.error(new ResponseStatusException(
                                HttpStatus.INTERNAL_SERVER_ERROR, e.getMessage(), e));
                    }
                })
                .switchIfEmpty(Mono.error(new ResponseStatusException(
                        HttpStatus.BAD_REQUEST, "Request body required")));
    }

    /** POST /api/kms/keys/{keyId}/verify — Verify content. */
    public Mono<ServerResponse> verifyContent(ServerRequest request) {
        String keyId = request.pathVariable("keyId");
        return request.bodyToMono(VerifyContentRequest.class)
                .flatMap(body -> {
                    try {
                        KeyHandle keyHandle = new KeyHandle(keyId);
                        byte[] content = Base64.getDecoder().decode(body.contentBase64());
                        byte[] signature = Base64.getDecoder().decode(body.signatureBase64());
                        ContentVerificationResult verificationResult = verifyContentUseCase.verifyContent(
                                keyHandle,
                                ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                                content,
                                signature);
                        List<Link> links = KmsLinks.forVerifyOperation(keyHandle);
                        VerificationResponse response = new VerificationResponse(
                                verificationResult == ContentVerificationResult.VALID,
                                verificationResult.name(),
                                links);
                        return ServerResponse.ok()
                                .contentType(MediaType.APPLICATION_JSON)
                                .bodyValue(response);
                    } catch (KeyNotUsableException | KeyUsageDeniedException e) {
                        return Mono.error(new ResponseStatusException(
                                HttpStatus.UNPROCESSABLE_ENTITY, e.getMessage(), e));
                    } catch (IllegalArgumentException e) {
                        return Mono.error(new ResponseStatusException(
                                HttpStatus.BAD_REQUEST, e.getMessage(), e));
                    } catch (Exception e) {
                        return Mono.error(new ResponseStatusException(
                                HttpStatus.INTERNAL_SERVER_ERROR, e.getMessage(), e));
                    }
                })
                .switchIfEmpty(Mono.error(new ResponseStatusException(
                        HttpStatus.BAD_REQUEST, "Request body required")));
    }

    // ---- Request/Response inner records ----

    /** Request body for generating a key. */
    public record GenerateKeyRequest(
            String authenticatedCallerIdentity,
            String algorithm,
            Set<String> usages,
            String label) {
    }

    /** Request body for signing content. */
    public record SignContentRequest(String contentBase64) {
    }

    /** Request body for verifying content. */
    public record VerifyContentRequest(String contentBase64, String signatureBase64) {
    }

    /** Response body for a sign operation. */
    public record SignatureResponse(String signatureBase64, List<Link> links) {
    }

    /** Response body for a verify operation. */
    public record VerificationResponse(boolean valid, String result, List<Link> links) {
    }

    /** Collection wrapper for key listing. */
    public record KeyCollectionResponse(List<KeyResponse> keys, List<Link> links) {
    }
}
