package spec.com.magrathea.trustengine.x509.certificate.revocation;

import com.magrathea.trustengine.x509.certificate.revocation.CertificateStatus;
import com.magrathea.trustengine.x509.certificate.revocation.CertificateStatusRepository;
import com.magrathea.trustengine.x509.certificate.revocation.OcspRequest;
import com.magrathea.trustengine.x509.certificate.revocation.OcspResponse;
import com.magrathea.trustengine.x509.certificate.revocation.OcspService;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationReason;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

public class OcspServiceSpec extends OcspServiceSpecSupport {

    public void it_returns_good_for_valid_non_revoked_certificate() {
        // Given an end-entity certificate exists with serial number SER-004 and is ACTIVE
        InMemoryCertificateStatusRepository repo = new InMemoryCertificateStatusRepository();
        repo.register("SER-004", CertificateStatus.CertificateStatusValue.GOOD, Optional.empty());

        OcspService service = new OcspService(repo);
        OcspRequest request = new OcspRequest("SER-004");
        OcspResponse response = service.determineStatus(request, data -> new byte[]{0x01, 0x02, 0x03});

        // Then the OCSP response status is "good"
        shouldEqual(response.status(), CertificateStatus.CertificateStatusValue.GOOD);
        shouldEqual(response.serialNumber(), "SER-004");
        shouldEqual(response.revocationReason().isEmpty(), true);
    }

    public void it_returns_revoked_for_revoked_certificate() {
        // Given an end-entity certificate exists and has been revoked with reason "keyCompromise"
        InMemoryCertificateStatusRepository repo = new InMemoryCertificateStatusRepository();
        repo.register("SER-005", CertificateStatus.CertificateStatusValue.REVOKED,
                Optional.of(RevocationReason.KEY_COMPROMISE));

        OcspService service = new OcspService(repo);
        OcspRequest request = new OcspRequest("SER-005");
        OcspResponse response = service.determineStatus(request, data -> new byte[]{0x01, 0x02, 0x03});

        // Then the OCSP response status is "revoked"
        shouldEqual(response.status(), CertificateStatus.CertificateStatusValue.REVOKED);
        shouldEqual(response.serialNumber(), "SER-005");
        shouldEqual(response.revocationReason().isPresent(), true);
        shouldEqual(response.revocationReason().get(), RevocationReason.KEY_COMPROMISE);
    }

    public void it_returns_unknown_for_unknown_certificate() {
        // Given no certificate exists with serial number "UNKNOWN-SERIAL"
        InMemoryCertificateStatusRepository repo = new InMemoryCertificateStatusRepository();

        OcspService service = new OcspService(repo);
        OcspRequest request = new OcspRequest("UNKNOWN-SERIAL");
        OcspResponse response = service.determineStatus(request, data -> new byte[]{0x01, 0x02, 0x03});

        // Then the OCSP response status is "unknown"
        shouldEqual(response.status(), CertificateStatus.CertificateStatusValue.UNKNOWN);
        shouldEqual(response.serialNumber(), "UNKNOWN-SERIAL");
        shouldEqual(response.revocationReason().isEmpty(), true);
    }

    public void it_signs_ocsp_response() {
        // Given an OCSP request for a valid certificate
        InMemoryCertificateStatusRepository repo = new InMemoryCertificateStatusRepository();
        repo.register("SER-006", CertificateStatus.CertificateStatusValue.GOOD, Optional.empty());

        byte[] expectedSignature = new byte[]{0x30, 0x45, 0x02, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x21,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00};

        OcspService service = new OcspService(repo);
        OcspRequest request = new OcspRequest("SER-006");
        OcspResponse response = service.determineStatus(request, data -> expectedSignature);

        // Then the OCSP response contains a signature field
        shouldEqual(response.signedBytes(), expectedSignature);
    }

    // --- In-memory certificate status repository for testing ---

    private static class InMemoryCertificateStatusRepository implements CertificateStatusRepository {
        private final Map<String, CertificateStatus> statusMap = new HashMap<>();

        public void register(String serialNumber, CertificateStatus.CertificateStatusValue status,
                             Optional<RevocationReason> reason) {
            statusMap.put(serialNumber, new CertificateStatus(serialNumber, status, reason));
        }

        @Override
        public Optional<CertificateStatus> findBySerialNumber(String serialNumber) {
            return Optional.ofNullable(statusMap.get(serialNumber));
        }
    }
}
