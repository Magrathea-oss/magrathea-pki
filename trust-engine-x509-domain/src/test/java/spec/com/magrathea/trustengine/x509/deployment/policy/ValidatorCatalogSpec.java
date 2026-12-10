package spec.com.magrathea.trustengine.x509.deployment.policy;

import com.magrathea.trustengine.x509.deployment.policy.ValidatorCatalog;
import com.magrathea.trustengine.x509.deployment.policy.ValidatorCatalogVersion;
import com.magrathea.trustengine.x509.deployment.policy.ValidatorId;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

public class ValidatorCatalogSpec extends ValidatorCatalogSpecSupport {
    public void it_accepts_catalog_with_version_and_validators() {
        ValidatorCatalogVersion version = new ValidatorCatalogVersion("validator-catalog-v1");
        Set<ValidatorId> validators = Set.of(
                new ValidatorId("validator-aa"),
                new ValidatorId("validator-bb"));

        shouldBeARecord();
        beConstructedWith(version, validators);

        version().shouldReturn(version);
        validators().shouldReturn(List.copyOf(validators));
    }

    public void it_rejects_null_version() {
        Set<ValidatorId> validators = Set.of(new ValidatorId("validator-aa"));

        rejects(() -> new ValidatorCatalog(null, validators));
    }

    public void it_rejects_null_validators_set() {
        ValidatorCatalogVersion version = new ValidatorCatalogVersion("validator-catalog-v1");

        rejects(() -> new ValidatorCatalog(version, null));
    }

    public void it_rejects_empty_validators_set() {
        ValidatorCatalogVersion version = new ValidatorCatalogVersion("validator-catalog-v1");
        Set<ValidatorId> emptySet = Set.of();

        rejects(() -> new ValidatorCatalog(version, emptySet));
    }

    public void it_accepts_catalog_with_single_validator() {
        ValidatorCatalogVersion version = new ValidatorCatalogVersion("validator-catalog-v1");
        Set<ValidatorId> validators = Set.of(new ValidatorId("validator-aa"));

        beConstructedWith(version, validators);

        version().shouldReturn(version);
        validators().shouldReturn(List.copyOf(validators));
    }

    public void it_rejects_duplicate_validator_ids() {
        ValidatorCatalogVersion version = new ValidatorCatalogVersion("validator-catalog-v1");
        ValidatorId id = new ValidatorId("validator-aa");
        List<ValidatorId> duplicates = List.of(id, id);

        rejects(() -> new ValidatorCatalog(version, duplicates));
    }

    public void it_preserves_version_accessor() {
        ValidatorCatalogVersion version = new ValidatorCatalogVersion("validator-catalog-v1");
        Set<ValidatorId> validators = Set.of(new ValidatorId("validator-aa"));

        beConstructedWith(version, validators);
        version().shouldReturn(version);
    }

    public void it_preserves_validators_accessor() {
        ValidatorCatalogVersion version = new ValidatorCatalogVersion("validator-catalog-v1");
        Set<ValidatorId> validators = Set.of(new ValidatorId("validator-aa"));

        beConstructedWith(version, validators);
        validators().shouldReturn(List.copyOf(validators));
    }

    public void it_snapshots_the_validator_collection_at_construction() {
        ValidatorId id = new ValidatorId("validator-aa");
        List<ValidatorId> source = new ArrayList<>(List.of(id));
        ValidatorCatalog catalog = new ValidatorCatalog(
                new ValidatorCatalogVersion("validator-catalog-v1"), source);

        source.clear();

        shouldEqual(catalog.validators(), List.of(id));
    }

    public void it_exposes_an_immutable_validator_snapshot() {
        ValidatorId id = new ValidatorId("validator-aa");
        ValidatorCatalog catalog = new ValidatorCatalog(
                new ValidatorCatalogVersion("validator-catalog-v1"), new ArrayList<>(List.of(id)));

        shouldThrow(UnsupportedOperationException.class)
                .during(() -> catalog.validators().add(new ValidatorId("validator-bb")));
        shouldEqual(catalog.validators(), List.of(id));
    }

    private static void rejects(Runnable construction) {
        try {
            construction.run();
            throw new AssertionError("Expected IllegalArgumentException but construction succeeded");
        } catch (IllegalArgumentException expected) {
            // expected
        }
    }
}
