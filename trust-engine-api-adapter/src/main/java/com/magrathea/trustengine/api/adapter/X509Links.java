package com.magrathea.trustengine.api.adapter;

import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.util.ArrayList;
import java.util.List;
import org.springframework.hateoas.IanaLinkRelations;
import org.springframework.hateoas.Link;
import org.springframework.hateoas.LinkRelation;

/**
 * Builds HATEOAS links for X.509 certificate profile and deployment policy resources
 * in the functional WebFlux adapter.
 *
 * <p>Traceability: UC-X509-PROFILE-ADMIT, UC-X509-PROFILE-LIST, UC-X509-PROFILE-GET,
 * UC-X509-DEPLOYMENT-POLICY.
 */
public final class X509Links {

    private static final String PROFILES_PATH = "/api/x509/profiles";
    private static final String DEPLOYMENT_POLICIES_PATH = "/api/x509/deployment-policies";

    private X509Links() {
    }

    /** Self link for a specific certificate profile resource. */
    public static Link profileSelf(CertificateProfileId profileId) {
        return Link.of(PROFILES_PATH + "/" + profileId.value(), IanaLinkRelations.SELF);
    }

    /** Link to the collection of all certificate profiles. */
    public static Link profileCollection() {
        return Link.of(PROFILES_PATH, IanaLinkRelations.COLLECTION);
    }

    /** Link to admit a new certificate profile (POST /api/x509/profiles). */
    public static Link admitProfile() {
        return Link.of(PROFILES_PATH, LinkRelation.of("admit"));
    }

    /** Link to evaluate a deployment policy. */
    public static Link evaluateDeploymentPolicy() {
        return Link.of(DEPLOYMENT_POLICIES_PATH, LinkRelation.of("evaluate"));
    }

    /** Builds the full set of links for a single profile resource. */
    public static List<Link> forSingleProfile(CertificateProfileId profileId) {
        List<Link> links = new ArrayList<>();
        links.add(profileSelf(profileId));
        links.add(profileCollection());
        links.add(evaluateDeploymentPolicy());
        return List.copyOf(links);
    }

    /** Builds links for a profile-list response (collection self, admit). */
    public static List<Link> forProfileCollection() {
        List<Link> links = new ArrayList<>();
        links.add(profileCollection().withSelfRel());
        links.add(admitProfile());
        return List.copyOf(links);
    }

    /** Builds links for a profile admission response (self, collection, evaluate). */
    public static List<Link> forAdmittedProfile(CertificateProfileId profileId) {
        List<Link> links = new ArrayList<>();
        links.add(profileSelf(profileId));
        links.add(profileCollection());
        links.add(evaluateDeploymentPolicy());
        return List.copyOf(links);
    }

    /** Builds links for a deployment-policy evaluation response. */
    public static List<Link> forDeploymentPolicyEvaluation() {
        List<Link> links = new ArrayList<>();
        links.add(evaluateDeploymentPolicy().withSelfRel());
        links.add(profileCollection());
        return List.copyOf(links);
    }
}
