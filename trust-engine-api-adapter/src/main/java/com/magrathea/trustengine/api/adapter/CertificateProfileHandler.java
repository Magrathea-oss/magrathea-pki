package com.magrathea.trustengine.api.adapter;

import com.magrathea.trustengine.application.x509.profile.AdmitCertificateProfileForIdentityFormationUseCase;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileAdmissionResult;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileEncoderPort;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileRepositoryPort;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileIdentity;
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
    private final CertificateProfileEncoderPort encoderPort;

    public CertificateProfileHandler(
            AdmitCertificateProfileForIdentityFormationUseCase admitUseCase,
            CertificateProfileRepositoryPort profileRepository,
            CertificateProfileEncoderPort encoderPort) {
        this.admitUseCase = admitUseCase;
        this.profileRepository = profileRepository;
        this.encoderPort = encoderPort;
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
                                .map(com.magrathea.trustengine.x509.profile.CertificateProfileIdentity::certificateProfileId)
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
        try {
            CertificateProfileId profileId = new CertificateProfileId(profileIdValue);
            java.util.Optional<CertificateProfile> profile = profileRepository.findById(profileId);
            if (profile.isEmpty()) {
                return Mono.error(new ResponseStatusException(
                        HttpStatus.NOT_FOUND, "Profile not found: " + profileIdValue));
            }
            List<Link> links = X509Links.forSingleProfile(profileId);
            ProfileResponse response = ProfileResponse.fromProfile(
                    profileId, profile.get(), links);
            return ServerResponse.ok()
                    .contentType(MediaType.APPLICATION_JSON)
                    .bodyValue(response);
        } catch (IllegalArgumentException e) {
            return Mono.error(new ResponseStatusException(
                    HttpStatus.BAD_REQUEST, "Invalid profile ID: " + profileIdValue, e));
        } catch (Exception e) {
            return Mono.error(new ResponseStatusException(
                    HttpStatus.NOT_FOUND, "Profile not found: " + profileIdValue, e));
        }
    }

    /** GET /api/x509/profiles — List all profiles. */
    public Mono<ServerResponse> listProfiles(ServerRequest request) {
        try {
            List<CertificateProfile> profiles = profileRepository.findAll();
            List<Link> collectionLinks = X509Links.forProfileCollection();
            List<ProfileResponse> responses = profiles.stream()
                    .map(profile -> {
                        CertificateProfileId pid = CertificateProfileIdentity.derivedFrom(
                                encoderPort.encodeCanonicalJson(profile)).certificateProfileId();
                        return ProfileResponse.fromProfile(
                                pid, profile, List.of(X509Links.profileSelf(pid)));
                    })
                    .toList();
            ProfileCollectionResponse collection = new ProfileCollectionResponse(
                    responses, collectionLinks);
            return ServerResponse.ok()
                    .contentType(MediaType.APPLICATION_JSON)
                    .bodyValue(collection);
        } catch (Exception e) {
            return Mono.error(new ResponseStatusException(
                    HttpStatus.INTERNAL_SERVER_ERROR, e.getMessage(), e));
        }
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
