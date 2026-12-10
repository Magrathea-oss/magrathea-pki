package com.magrathea.trustengine.api.adapter;

import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.ArrayList;
import java.util.List;
import org.springframework.hateoas.IanaLinkRelations;
import org.springframework.hateoas.Link;
import org.springframework.hateoas.LinkRelation;

/**
 * Builds HATEOAS links for KMS key resources in the functional WebFlux adapter.
 *
 * <p>Traceability: UC-KMS-GENERATE, UC-KMS-LIST, UC-KMS-GET, UC-KMS-DESTROY,
 * UC-KMS-SIGN, UC-KMS-VERIFY-CONTENT.
 */
public final class KmsLinks {

    private static final String KMS_KEYS_PATH = "/api/kms/keys";

    static final String KEY_BASE_PROFILES_PATH = "/api/kms/key-base-profiles";

    private KmsLinks() {
    }

    /** Self link for a specific key resource. */
    public static Link self(KeyHandle keyHandle) {
        return Link.of(KMS_KEYS_PATH + "/" + keyHandle.token(), IanaLinkRelations.SELF);
    }

    /** Link to the collection of all keys. */
    public static Link collection() {
        return Link.of(KMS_KEYS_PATH, IanaLinkRelations.COLLECTION);
    }

    /** Link to generate a new key (POST /api/kms/keys). */
    public static Link generate() {
        return Link.of(KMS_KEYS_PATH, LinkRelation.of("generate"));
    }

    public static Link keyBaseProfiles() {
        return Link.of(KEY_BASE_PROFILES_PATH, IanaLinkRelations.SELF);
    }

    /** Link to destroy a specific key. */
    public static Link destroy(KeyHandle keyHandle) {
        return Link.of(KMS_KEYS_PATH + "/" + keyHandle.token(), LinkRelation.of("destroy"));
    }

    /** Link to sign content using a specific key. */
    public static Link sign(KeyHandle keyHandle) {
        return Link.of(KMS_KEYS_PATH + "/" + keyHandle.token() + "/sign", LinkRelation.of("sign"));
    }

    /** Link to verify content using a specific key. */
    public static Link verify(KeyHandle keyHandle) {
        return Link.of(KMS_KEYS_PATH + "/" + keyHandle.token() + "/verify", LinkRelation.of("verify"));
    }

    /** Builds the full set of operation links for a single key resource. */
    public static List<Link> forSingleKey(KeyHandle keyHandle) {
        List<Link> links = new ArrayList<>();
        links.add(self(keyHandle));
        links.add(collection());
        links.add(destroy(keyHandle));
        links.add(sign(keyHandle));
        links.add(verify(keyHandle));
        return List.copyOf(links);
    }

    /** Builds links for a key-list response (collection self, generate). */
    public static List<Link> forKeyCollection() {
        List<Link> links = new ArrayList<>();
        links.add(collection().withSelfRel());
        links.add(generate());
        return List.copyOf(links);
    }

    /** Builds links for a key generation response (self, collection, sign, verify, destroy). */
    public static List<Link> forGeneratedKey(KeyHandle keyHandle) {
        List<Link> links = new ArrayList<>();
        links.add(self(keyHandle));
        links.add(collection());
        links.add(sign(keyHandle));
        links.add(verify(keyHandle));
        links.add(destroy(keyHandle));
        return List.copyOf(links);
    }

    /** Builds links for a sign response (self, verify). */
    public static List<Link> forSignOperation(KeyHandle keyHandle) {
        List<Link> links = new ArrayList<>();
        links.add(self(keyHandle));
        links.add(verify(keyHandle));
        return List.copyOf(links);
    }

    /** Builds links for a verify response (self, sign). */
    public static List<Link> forVerifyOperation(KeyHandle keyHandle) {
        List<Link> links = new ArrayList<>();
        links.add(self(keyHandle));
        links.add(sign(keyHandle));
        return List.copyOf(links);
    }

    /** Builds links for a destroy response (collection, generate). */
    public static List<Link> forDestroyedKey() {
        List<Link> links = new ArrayList<>();
        links.add(collection());
        links.add(generate());
        return List.copyOf(links);
    }
}
