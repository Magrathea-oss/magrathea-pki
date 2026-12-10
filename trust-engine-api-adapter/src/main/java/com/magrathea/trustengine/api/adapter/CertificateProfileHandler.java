package com.magrathea.trustengine.api.adapter;

import com.magrathea.trustengine.application.x509.profile.AdmitCertificateProfileForIdentityFormationUseCase;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileAdmissionResult;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileIdentity;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileRepositoryPort;
import com.magrathea.trustengine.application.x509.profile.ListCertificateProfilesUseCase;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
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
 * Functional WebFlux handler for X.509 certificate profile REST endpoints.
 *
 * <p>Implements the {@code extract -> delegate -> response} adapter pattern.
 * All handlers accept {@code ServerRequest} and return {@code Mono<ServerResponse>}.
 *
 * <p>Traceability: UC-X509-PROFILE-ADMIT, UC-X509-PROFILE-LIST, UC-X509-PROFILE-GET.
 */
public final class CertificateProfileHandler {

    private final AdmitCertificateProfileForIdentityFormationUseCase admitUseCase;
    private final CertificateProfileRepositoryPort profileRepository;
    private final ListCertificateProfilesUseCase listUseCase;

    public CertificateProfileHandler(
            AdmitCertificateProfileForIdentityFormationUseCase admitUseCase,
            CertificateProfileRepositoryPort profileRepository,
            ListCertificateProfilesUseCase listUseCase) {
        this.admitUseCase = admitUseCase;
        this.profileRepository = profileRepository;
        this.listUseCase = listUseCase;
    }

    /** POST /api/x509/profiles — Admit a certificate profile. */
    public Mono<ServerResponse> admitProfile(ServerRequest request) {
        return request.bodyToMono(AdmitProfileRequest.class)
                .flatMap(body -> {
                    try {
                        byte[] yamlBytes = Base64.getDecoder().decode(body.yamlBase64());
                        CertificateProfileAdmissionResult result = admitUseCase.admit(yamlBytes);
                        if (result.failure().isPresent()) {
                            var failure = result.failure().get();
                            return Mono.error(new ResponseStatusException(
                                    HttpStatus.UNPROCESSABLE_ENTITY,
                                    "Profile admission failed: " + failure.code()
                                            + " on field " + failure.fieldName()));
                        }
                        CertificateProfile profile = result.certificateProfile().orElseThrow();
                        CertificateProfileId profileId = result.identity()
                                .map(CertificateProfileIdentity::certificateProfileId)
                                .orElseThrow();
                        List<Link> links = X509Links.forAdmittedProfile(profileId);
                        ProfileResponse response = ProfileResponse.fromProfile(
                                profileId, profile, links);
                        return ServerResponse.status(HttpStatus.CREATED)
                                .contentType(MediaType.APPLICATION_JSON)
                                .bodyValue(response);
                    } catch (IllegalArgumentException e) {
                        return Mono.error(new ResponseStatusException(
                                HttpStatus.BAD_REQUEST, e.getMessage(), e));
                    } catch (Exception e) {
                        return Mono.error(new ResponseStatusException(
                                HttpStatus.UNPROCESSABLE_ENTITY, e.getMessage(), e));
                    }
                })
                .switchIfEmpty(Mono.error(new ResponseStatusException(
                        HttpStatus.BAD_REQUEST, "Request body required")));
    }

    /** GET /api/x509/profiles/{profileId} — Get profile by ID. */
    public Mono<ServerResponse> getProfile(ServerRequest request) {
        String profileIdValue = request.pathVariable("profileId");
        CertificateProfileId profileId;
        try {
            profileId = new CertificateProfileId(profileIdValue);
        } catch (IllegalArgumentException e) {
            return Mono.error(new ResponseStatusException(
                    HttpStatus.BAD_REQUEST, "Invalid profile ID: " + profileIdValue, e));
        }
        return Mono.defer(() -> profileRepository.findById(profileId))
                .flatMap(profile -> {
                    List<Link> links = X509Links.forSingleProfile(profileId);
                    ProfileResponse response = ProfileResponse.fromProfile(profileId, profile, links);
                    return ServerResponse.ok()
                            .contentType(MediaType.APPLICATION_JSON)
                            .bodyValue(response);
                })
                .switchIfEmpty(Mono.error(new ResponseStatusException(
                        HttpStatus.NOT_FOUND, "Profile not found: " + profileIdValue)))
                .onErrorMap(error -> error instanceof ResponseStatusException
                        ? error
                        : new ResponseStatusException(
                                HttpStatus.NOT_FOUND, "Profile not found: " + profileIdValue, error));
    }

    /** GET /api/x509/profiles — List all profiles. */
    public Mono<ServerResponse> listProfiles(ServerRequest request) {
        return Mono.defer(() -> {
            List<Link> collectionLinks = X509Links.forProfileCollection();
            return listUseCase.list()
                    .map(item -> ProfileResponse.fromProfile(
                            item.profileId(), item.profile(),
                            List.of(X509Links.profileSelf(item.profileId()))))
                    .collectList()
                    .flatMap(responses -> ServerResponse.ok()
                            .contentType(MediaType.APPLICATION_JSON)
                            .bodyValue(new ProfileCollectionResponse(responses, collectionLinks)));
        }).onErrorMap(error -> new ResponseStatusException(
                HttpStatus.INTERNAL_SERVER_ERROR, error.getMessage(), error));
    }

    // ---- Request/Response inner records ----

    /** Request body for admitting a certificate profile. */
    public record AdmitProfileRequest(String yamlBase64) {
    }

    /** Collection wrapper for profile listing. */
    public record ProfileCollectionResponse(
            List<ProfileResponse> profiles,
            List<Link> links) {
    }
}
