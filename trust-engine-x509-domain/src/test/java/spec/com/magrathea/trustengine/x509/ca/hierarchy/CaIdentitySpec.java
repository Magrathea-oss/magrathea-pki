package spec.com.magrathea.trustengine.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.ca.hierarchy.CaIdentity;
import com.magrathea.trustengine.x509.ca.hierarchy.CaType;

public class CaIdentitySpec extends CaIdentitySpecSupport {

    public void it_creates_a_root_ca_identity_with_subject_dn() {
        CaIdentity identity = new CaIdentity(
                "CN=Magrathea Root CA 2026,O=Magrathea PKI",
                CaType.ROOT);

        shouldEqual(identity.subject(), "CN=Magrathea Root CA 2026,O=Magrathea PKI");
        shouldEqual(identity.type(), CaType.ROOT);
    }

    public void it_creates_an_intermediate_ca_identity_with_subject_dn() {
        CaIdentity identity = new CaIdentity(
                "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI",
                CaType.INTERMEDIATE);

        shouldEqual(identity.subject(), "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI");
        shouldEqual(identity.type(), CaType.INTERMEDIATE);
    }

    public void it_rejects_null_subject() {
        beConstructedWith((String) null, CaType.ROOT);
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_null_ca_type() {
        beConstructedWith("CN=Test CA,O=Test", (CaType) null);
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }
}
