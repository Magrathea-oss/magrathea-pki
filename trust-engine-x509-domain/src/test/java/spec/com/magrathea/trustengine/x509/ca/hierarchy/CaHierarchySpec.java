package spec.com.magrathea.trustengine.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchy;
import com.magrathea.trustengine.x509.ca.hierarchy.CaEntry;
import com.magrathea.trustengine.x509.ca.hierarchy.CaIdentity;
import com.magrathea.trustengine.x509.ca.hierarchy.CaType;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.certificate.issuance.TbsCertificateStruct;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;

import java.math.BigInteger;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

public class CaHierarchySpec extends CaHierarchySpecSupport {

    private static IssuedCertificate sampleCertificate() {
        BasicConstraints caConstraint = new BasicConstraints(true, 0);
        Instant now = Instant.now();
        return new IssuedCertificate(
                new CertificateProfileId("x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000"),
                new SigningKeyReference("ca-key-001"),
                "CN=Test,O=Test", "CN=Test,O=Test",
                new TbsCertificateStruct("CN=Test,O=Test", BigInteger.ONE, "CN=Test,O=Test",
                        now.minus(1, java.time.temporal.ChronoUnit.DAYS),
                        now.plus(3650, java.time.temporal.ChronoUnit.DAYS),
                        new byte[]{0x04, 0x00}, List.of()),
                new byte[]{0x30, 0x45},
                caConstraint,
                now.minus(1, java.time.temporal.ChronoUnit.DAYS),
                now.plus(3650, java.time.temporal.ChronoUnit.DAYS));
    }

    public void it_creates_a_hierarchy_with_root_and_intermediate_cas() {
        CaEntry root = new CaEntry(
                new CaIdentity("CN=Magrathea Root CA 2026,O=Magrathea PKI", CaType.ROOT),
                sampleCertificate(),
                List.of());
        CaEntry intermediate = new CaEntry(
                new CaIdentity("CN=Magrathea Intermediate CA 2026,O=Magrathea PKI", CaType.INTERMEDIATE),
                sampleCertificate(),
                List.of());

        CaHierarchy hierarchy = new CaHierarchy(List.of(root), List.of(intermediate));

        shouldEqual(hierarchy.rootCAs().size(), 1);
        shouldEqual(hierarchy.rootCAs().get(0).identity().subject(),
                "CN=Magrathea Root CA 2026,O=Magrathea PKI");
        shouldEqual(hierarchy.intermediateCAs().size(), 1);
        shouldEqual(hierarchy.intermediateCAs().get(0).identity().subject(),
                "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI");
    }

    public void it_snapshots_root_and_intermediate_lists_at_construction() {
        List<CaEntry> roots = new ArrayList<>();
        List<CaEntry> intermediates = new ArrayList<>();
        CaHierarchy hierarchy = new CaHierarchy(roots, intermediates);

        roots.add(entry("CN=Root,O=Test", CaType.ROOT));
        intermediates.add(entry("CN=Intermediate,O=Test", CaType.INTERMEDIATE));

        shouldEqual(hierarchy.rootCAs().size(), 0);
        shouldEqual(hierarchy.intermediateCAs().size(), 0);
    }

    public void it_exposes_root_and_intermediate_snapshots_as_immutable_lists() {
        List<CaEntry> roots = new ArrayList<>(List.of(entry("CN=Root,O=Test", CaType.ROOT)));
        List<CaEntry> intermediates = new ArrayList<>(List.of(
                entry("CN=Intermediate,O=Test", CaType.INTERMEDIATE)));
        CaHierarchy hierarchy = new CaHierarchy(roots, intermediates);

        shouldThrow(UnsupportedOperationException.class)
                .during(() -> hierarchy.rootCAs().add(entry("CN=Other Root,O=Test", CaType.ROOT)));
        shouldThrow(UnsupportedOperationException.class)
                .during(() -> hierarchy.intermediateCAs().add(entry("CN=Other Intermediate,O=Test", CaType.INTERMEDIATE)));
    }

    public void it_rejects_null_root_ca_list() {
        List<CaEntry> nullList = null;
        List<CaEntry> emptyList = List.of();
        beConstructedWith(nullList, emptyList);
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    private static CaEntry entry(String subject, CaType type) {
        return new CaEntry(new CaIdentity(subject, type), sampleCertificate(), List.of());
    }

    public void it_rejects_null_intermediate_ca_list() {
        CaEntry root = new CaEntry(
                new CaIdentity("CN=Test Root CA,O=Test", CaType.ROOT),
                sampleCertificate(),
                List.of());
        List<CaEntry> rootList = List.of(root);
        List<CaEntry> nullList = null;
        beConstructedWith(rootList, nullList);
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }
}
