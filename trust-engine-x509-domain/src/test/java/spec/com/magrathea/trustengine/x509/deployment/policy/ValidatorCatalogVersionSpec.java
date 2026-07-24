package spec.com.magrathea.trustengine.x509.deployment.policy;

import com.magrathea.trustengine.x509.deployment.policy.ValidatorCatalogVersion;

public class ValidatorCatalogVersionSpec extends ValidatorCatalogVersionSpecSupport {
    public void it_accepts_valid_catalog_version_v1() {
        String validVersion = "validator-catalog-v1";

        shouldBeARecord();
        beConstructedWith(validVersion);

        value().shouldReturn(validVersion);
    }

    public void it_rejects_null_catalog_version() {
        beConstructedWith((String) null);

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_empty_catalog_version() {
        beConstructedWith("");

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_catalog_version_with_leading_whitespace() {
        beConstructedWith(" validator-catalog-v1");

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_unsupported_catalog_version_v0() {
        beConstructedWith("validator-catalog-v0");

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }
}
