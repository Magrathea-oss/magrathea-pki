package com.magrathea.trustengine.api.adapter;

import com.magrathea.trustengine.application.kms.key.KeyHandleAdmissionPort;
import com.magrathea.trustengine.application.kms.signing.ContentVerificationResult;
import com.magrathea.trustengine.application.kms.signing.profile.ContentProfileException;
import com.magrathea.trustengine.application.kms.signing.profile.ProfiledContentUseCase;
import com.magrathea.trustengine.application.kms.destruction.DestroyKeyCommand;
import com.magrathea.trustengine.application.kms.destruction.DestroyKeyUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyFromBaseProfileUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.ReadKeyBaseProfileMetadataUseCase;
import com.magrathea.trustengine.application.kms.profile.KeyBaseProfile;
import com.magrathea.trustengine.application.kms.profile.KeyBaseProfileException;
import com.magrathea.trustengine.application.kms.profile.KeyBaseProfileRevision;
import com.magrathea.trustengine.application.kms.encryption.EncryptionNonceAllocationFailureException;
import com.magrathea.trustengine.application.kms.lifecycle.KeyClientAccessUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.KeyListEntry;
import com.magrathea.trustengine.application.kms.lifecycle.KeyNotUsableException;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUsageDeniedException;
import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import java.security.Principal;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import org.springframework.hateoas.Link;
import org.springframework.hateoas.LinkRelation;
import org.springframework.hateoas.MediaTypes;
import org.springframework.hateoas.mediatype.hal.HalModelBuilder;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;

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

    private final GenerateKeyFromBaseProfileUseCase generation;
    private final ReadKeyBaseProfileMetadataUseCase keyMetadata;
    private final DestroyKeyUseCase destroyKeyUseCase;
    private final ProfiledContentUseCase profiledContent;
    private final Scheduler custodyWorker;
    private final KeyClientAccessUseCase keyClientAccessUseCase;
    private final KeyHandleAdmissionPort keyHandleAdmissionPort;

    public KmsKeyHandler(
            GenerateKeyFromBaseProfileUseCase generation,
            ReadKeyBaseProfileMetadataUseCase keyMetadata,
            DestroyKeyUseCase destroyKeyUseCase,
            ProfiledContentUseCase profiledContent,
            Scheduler custodyWorker,
            KeyClientAccessUseCase keyClientAccessUseCase,
            KeyHandleAdmissionPort keyHandleAdmissionPort) {
        this.generation = Objects.requireNonNull(generation, "generation");
        this.keyMetadata = Objects.requireNonNull(keyMetadata, "keyMetadata");
        this.destroyKeyUseCase = destroyKeyUseCase;
        this.profiledContent = Objects.requireNonNull(profiledContent, "profiledContent");
        this.custodyWorker = Objects.requireNonNull(custodyWorker, "custodyWorker");
        this.keyClientAccessUseCase = keyClientAccessUseCase;
        this.keyHandleAdmissionPort = keyHandleAdmissionPort;
    }

    /** GET /api/kms/key-base-profiles — List the operator's available key templates. */
    public Mono<ServerResponse> listKeyBaseProfiles(ServerRequest request) {
        return requirePrincipal(request)
                .flatMap(caller -> Mono.fromCallable(() -> generation.availableTo(caller.getName()))
                        .subscribeOn(custodyWorker))
                .flatMap(profiles -> ServerResponse.ok().cacheControl(CacheControl.noStore()).contentType(MediaTypes.HAL_JSON)
                        .bodyValue(HalModelBuilder.halModel()
                                .links(List.of(KmsLinks.keyBaseProfiles(), KmsLinks.generate()))
                                .embed(profiles.stream().map(KeyBaseProfileView::from).toList(),
                                        LinkRelation.of("key-base-profiles"))
                                .build()))
                .onErrorResume(KeyBaseProfileException.class, KmsKeyHandler::keyBaseProfileRefusal);
    }

    /** POST /api/kms/keys — Generate a new key using an approved template. */
    public Mono<ServerResponse> generateKey(ServerRequest request) {
        return requirePrincipal(request).flatMap(caller -> requiredBody(request, GenerateKeyRequest.class)
                .flatMap(body -> Mono.fromCallable(() -> generation.generate(caller.getName(),
                        body.profileRevision() == null ? null : new KeyBaseProfileRevision(body.profileRevision()),
                        Objects.requireNonNullElse(body.label(), "")))
                        .subscribeOn(custodyWorker)))
                .flatMap(result -> {
                    var key = result.key();
                    return ServerResponse.created(KmsLinks.self(key.keyHandle()).toUri())
                            .contentType(MediaTypes.HAL_JSON)
                            .bodyValue(keyRepresentation(key.keyHandle(), key.metadata(), result.profileRevision(),
                                    KmsLinks.forGeneratedKey(key.keyHandle())));
                })
                .onErrorResume(KeyBaseProfileException.class, KmsKeyHandler::keyBaseProfileRefusal)
                .onErrorMap(EncryptionNonceAllocationFailureException.class,
                        failure -> new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, null, failure));
    }

    /** GET /api/kms/keys — List ordinary client-visible keys. */
    public Mono<ServerResponse> listKeys(ServerRequest request) {
        try {
            List<KeyListEntry> visibleKeys = keyClientAccessUseCase.listKeys();
            List<Link> collectionLinks = KmsLinks.forKeyCollection();
            List<KeyResponse> responses = visibleKeys.stream()
                    .map(entry -> KeyResponse.fromMetadata(
                            entry.keyHandle(),
                            entry.metadata(),
                            List.of(KmsLinks.self(entry.keyHandle()))))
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

    /** GET /api/kms/keys/{keyId} — Get key metadata and available generation provenance. */
    public Mono<ServerResponse> getKey(ServerRequest request) {
        return Mono.fromCallable(() -> {
            var handle = keyHandleAdmissionPort.admit(request.pathVariable("keyId"));
            var key = keyMetadata.readVisibleKey(handle);
            return keyRepresentation(handle, key.metadata(), key.profileRevision().orElse(null),
                    KmsLinks.forSingleKey(handle));
        }).subscribeOn(custodyWorker)
                .onErrorMap(failure -> !(failure instanceof KeyBaseProfileException),
                        failure -> new ResponseStatusException(HttpStatus.NOT_FOUND, null, failure))
                .flatMap(key -> ServerResponse.ok().contentType(MediaTypes.HAL_JSON).bodyValue(key))
                .onErrorResume(KeyBaseProfileException.class, KmsKeyHandler::keyBaseProfileRefusal);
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
            KeyHandle keyHandle = keyHandleAdmissionPort.admit(keyId);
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

    /** POST /api/kms/keys/{keyId}/sign — Sign content using the selected profile. */
    public Mono<ServerResponse> signContent(ServerRequest request) {
        return requirePrincipal(request).flatMap(caller -> requiredBody(request, SignContentRequest.class)
                .flatMap(body -> Mono.fromCallable(() -> {
                    var key = keyHandleAdmissionPort.admit(request.pathVariable("keyId"));
                    var signed = profiledContent.sign(caller.getName(), key, body.profileRevision(),
                            inputBytes(body.contentBase64()));
                    return new SignatureResponse(Base64.getEncoder().encodeToString(signed.signature()),
                            signed.profileRevision(), KmsLinks.forSignOperation(key));
                }).subscribeOn(custodyWorker)))
                .flatMap(response -> ServerResponse.ok().contentType(MediaType.APPLICATION_JSON).bodyValue(response))
                .onErrorResume(ContentProfileException.class, KmsKeyHandler::contentProfileRefusal)
                .onErrorMap(KmsKeyHandler::contentInputFailure);
    }

    /** POST /api/kms/keys/{keyId}/verify — Verify content using the selected profile. */
    public Mono<ServerResponse> verifyContent(ServerRequest request) {
        return requirePrincipal(request).flatMap(caller -> requiredBody(request, VerifyContentRequest.class)
                .flatMap(body -> Mono.fromCallable(() -> {
                    var key = keyHandleAdmissionPort.admit(request.pathVariable("keyId"));
                    var verified = profiledContent.verify(caller.getName(), key, body.profileRevision(),
                            inputBytes(body.contentBase64()), inputBytes(body.signatureBase64()));
                    var result = verified.result();
                    return new VerificationResponse(result == ContentVerificationResult.VALID, result.name(),
                            verified.profileRevision(), KmsLinks.forVerifyOperation(key));
                }).subscribeOn(custodyWorker)))
                .flatMap(response -> ServerResponse.ok().contentType(MediaType.APPLICATION_JSON).bodyValue(response))
                .onErrorResume(ContentProfileException.class, KmsKeyHandler::contentProfileRefusal)
                .onErrorMap(KmsKeyHandler::contentInputFailure);
    }

    private static Mono<? extends Principal> requirePrincipal(ServerRequest request) {
        return request.principal().switchIfEmpty(Mono.error(new ResponseStatusException(HttpStatus.UNAUTHORIZED)));
    }

    private static <T> Mono<T> requiredBody(ServerRequest request, Class<T> bodyType) {
        return request.bodyToMono(bodyType).switchIfEmpty(Mono.error(new ResponseStatusException(
                HttpStatus.BAD_REQUEST, "Request body required")));
    }

    private static byte[] inputBytes(String input) {
        if (input == null) throw new IllegalArgumentException("Expected base64 input");
        return Base64.getDecoder().decode(input);
    }

    private static Mono<ServerResponse> contentProfileRefusal(ContentProfileException failure) {
        var status = switch (failure.reason()) {
            case PROFILE_DENIED, OPERATION_NOT_PERMITTED -> HttpStatus.FORBIDDEN;
            case PROFILE_UNAVAILABLE, INCOMPATIBLE_KEY -> HttpStatus.UNPROCESSABLE_CONTENT;
            case INVALID_DOCUMENT -> HttpStatus.SERVICE_UNAVAILABLE;
        };
        return ServerResponse.status(status).contentType(MediaType.APPLICATION_JSON)
                .bodyValue(Map.of("code", failure.reason().name()));
    }

    private static Throwable contentInputFailure(Throwable failure) {
        if (failure instanceof KeyNotUsableException || failure instanceof KeyUsageDeniedException) {
            return new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, failure.getMessage(), failure);
        }
        if (failure instanceof IllegalArgumentException) {
            return new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid content operation input", failure);
        }
        return failure;
    }

    private static Mono<ServerResponse> keyBaseProfileRefusal(KeyBaseProfileException failure) {
        var status = switch (failure.reason()) {
            case PROFILE_DENIED -> HttpStatus.FORBIDDEN;
            case INVALID_DOCUMENT, EVIDENCE_UNAVAILABLE -> HttpStatus.SERVICE_UNAVAILABLE;
            case EVIDENCE_CONFLICT -> HttpStatus.CONFLICT;
            case INVALID_REVISION, PROFILE_UNAVAILABLE, UNSUPPORTED_GENERATION, INCOMPATIBLE_USAGES ->
                    HttpStatus.UNPROCESSABLE_CONTENT;
        };
        return ServerResponse.status(status).contentType(MediaType.APPLICATION_JSON)
                .bodyValue(Map.of("code", failure.reason().name()));
    }

    private static Object keyRepresentation(KeyHandle handle, KeyMetadata metadata,
            KeyBaseProfileRevision revision, List<Link> links) {
        var fields = new KeyView(handle.token(), metadata.algorithm().wireToken(),
                metadata.usages().stream().map(KmsKeyUsage::wireToken).sorted().toList(),
                metadata.label(), metadata.state().wireToken(), metadata.origin().wireToken(),
                metadata.createdAt(), revision == null ? null : revision.value());
        return HalModelBuilder.halModelOf(fields).links(links).build();
    }

    public record GenerateKeyRequest(String profileRevision, String label) {
    }

    public record KeyBaseProfileView(String profileRevision, String algorithm, List<String> usages) {
        private static KeyBaseProfileView from(KeyBaseProfile profile) {
            return new KeyBaseProfileView(profile.revision().value(), profile.algorithm().wireToken(),
                    profile.usages().stream().map(KmsKeyUsage::wireToken).sorted().toList());
        }
    }

    public record KeyView(String keyId, String algorithm, List<String> usages, String label,
            String state, String origin, Instant createdAt, String profileRevision) {
    }

    /** Request body for signing content. */
    public record SignContentRequest(String contentBase64, String profileRevision) {
    }

    /** Request body for verifying content. */
    public record VerifyContentRequest(String contentBase64, String signatureBase64, String profileRevision) {
    }

    /** Response body for a sign operation. */
    public record SignatureResponse(String signatureBase64, String profileRevision, List<Link> links) {
    }

    /** Response body for a verify operation. */
    public record VerificationResponse(boolean valid, String result, String profileRevision, List<Link> links) {
    }

    /** Collection wrapper for key listing. */
    public record KeyCollectionResponse(List<KeyResponse> keys, List<Link> links) {
    }
}
