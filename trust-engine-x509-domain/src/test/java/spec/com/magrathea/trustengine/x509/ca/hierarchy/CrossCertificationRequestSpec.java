package spec.com.magrathea.trustengine.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.ca.hierarchy.CrossCertificationRequest;
import com.magrathea.trustengine.x509.ca.hierarchy.CaIdentity;
import com.magrathea.trustengine.x509.ca.hierarchy.CaType;

public class CrossCertificationRequestSpec extends CrossCertificationRequestSpecSupport {

    public void it_creates_a_cross_certification_request() {
        CaIdentity firstIdentity = new CaIdentity(
                "CN=Magrathea Root CA 2026,O=Magrathea PKI", CaType.ROOT);
        CaIdentity secondIdentity = new CaIdentity(
                "CN=Partner Root CA 2026,O=Partner PKI", CaType.ROOT);

        CrossCertificationRequest request = new CrossCertificationRequest(
                firstIdentity, secondIdentity);

        shouldEqual(request.firstIdentity(), firstIdentity);
        shouldEqual(request.secondIdentity(), secondIdentity);
    }

    public void it_rejects_null_first_identity() {
        CaIdentity secondIdentity = new CaIdentity(
                "CN=Partner Root CA,O=Partner PKI", CaType.ROOT);

        beConstructedWith((CaIdentity) null, secondIdentity);
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_null_second_identity() {
        CaIdentity firstIdentity = new CaIdentity(
                "CN=Magrathea Root CA,O=Magrathea PKI", CaType.ROOT);

        beConstructedWith(firstIdentity, (CaIdentity) null);
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }
}
