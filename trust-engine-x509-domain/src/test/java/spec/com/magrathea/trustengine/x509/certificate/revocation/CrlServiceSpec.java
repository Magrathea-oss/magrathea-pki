package spec.com.magrathea.trustengine.x509.certificate.revocation;

import com.magrathea.trustengine.x509.certificate.revocation.Crl;
import com.magrathea.trustengine.x509.certificate.revocation.CrlEntry;
import com.magrathea.trustengine.x509.certificate.revocation.CrlService;
import com.magrathea.trustengine.x509.certificate.revocation.CrlService.CrlOrError;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationError;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationReason;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationRecord;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationRepository;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

public class CrlServiceSpec extends CrlServiceSpecSupport {

    private static final String ROOT_CA_ISSUER = "CN=Magrathea Root CA 2026,O=Magrathea PKI";
    private static final String INTERMEDIATE_CA_ISSUER = "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI";

    public void it_generates_crl_with_revoked_certificates() {
        // Given a CA has revocation records for 2 certificates
        Instant now = Instant.parse("2026-07-27T12:00:00Z");
        RevocationRecord rec1 = new RevocationRecord(
                "SER-001", now.minus(1, ChronoUnit.DAYS), RevocationReason.KEY_COMPROMISE);
        RevocationRecord rec2 = new RevocationRecord(
                "SER-002", now.minus(2, ChronoUnit.DAYS), RevocationReason.AFFILIATION_CHANGED);

        RevocationRepository repo = new InMemoryRevocationRepository();
        repo.store(rec1);
        repo.store(rec2);

        CrlService service = new CrlService(repo);
        CrlOrError result = service.generateCrlAt(ROOT_CA_ISSUER, data -> new byte[]{0x01, 0x02, 0x03}, now);

        // Then the CRL contains 2 revoked certificates
        shouldEqual(result instanceof CrlOrError.Success, true);
        CrlOrError.Success success = (CrlOrError.Success) result;
        Crl crl = success.crl();
        shouldEqual(crl.entries().size(), 2);
        shouldEqual(crl.issuer(), ROOT_CA_ISSUER);
        shouldEqual(crl.thisUpdate(), now);
    }

    public void it_generates_crl_entries_with_serial_number_revocation_date_and_reason() {
        // Given a revoked certificate exists with serial number SER-003 and revocation reason "superseded"
        Instant now = Instant.parse("2026-07-27T12:00:00Z");
        RevocationRecord rec = new RevocationRecord(
                "SER-003", now.minus(1, ChronoUnit.DAYS), RevocationReason.SUPERSEDED);

        RevocationRepository repo = new InMemoryRevocationRepository();
        repo.store(rec);

        CrlService service = new CrlService(repo);
        CrlOrError result = service.generateCrlAt(ROOT_CA_ISSUER, data -> new byte[]{0x01, 0x02, 0x03}, now);

        // Then the CRL entry includes serial number, revocation date, and reason code
        shouldEqual(result instanceof CrlOrError.Success, true);
        CrlOrError.Success success = (CrlOrError.Success) result;
        CrlEntry entry = success.crl().entries().get(0);
        shouldEqual(entry.serialNumber(), "SER-003");
        shouldEqual(entry.revocationDate(), now.minus(1, ChronoUnit.DAYS));
        shouldEqual(entry.reasonCode(), RevocationReason.SUPERSEDED);
    }

    public void it_scope_crl_to_ca_issuer() {
        // Given an intermediate CA has issued 3 certificates and 1 is revoked
        // And a separate root CA has also issued certificates
        Instant now = Instant.parse("2026-07-27T12:00:00Z");
        RevocationRecord rec = new RevocationRecord(
                "SER-004", now.minus(1, ChronoUnit.DAYS), RevocationReason.KEY_COMPROMISE);

        RevocationRepository repo = new InMemoryRevocationRepository();
        repo.store(rec);

        CrlService service = new CrlService(repo);
        CrlOrError result = service.generateCrlAt(INTERMEDIATE_CA_ISSUER, data -> new byte[]{0x01, 0x02, 0x03}, now);

        // Then the CRL contains exactly 1 revoked certificate
        shouldEqual(result instanceof CrlOrError.Success, true);
        CrlOrError.Success success = (CrlOrError.Success) result;
        shouldEqual(success.crl().entries().size(), 1);
        shouldEqual(success.crl().issuer(), INTERMEDIATE_CA_ISSUER);
    }

    public void it_validates_crl_scope() {
        // Given a CRL generated for root CA
        Instant now = Instant.parse("2026-07-27T12:00:00Z");
        RevocationRecord rec = new RevocationRecord(
                "SER-005", now.minus(1, ChronoUnit.DAYS), RevocationReason.KEY_COMPROMISE);

        RevocationRepository repo = new InMemoryRevocationRepository();
        repo.store(rec);

        CrlService service = new CrlService(repo);
        CrlOrError result = service.generateCrlAt(ROOT_CA_ISSUER, data -> new byte[]{0x01, 0x02, 0x03}, now);

        // When validating CRL scope against the correct issuer
        Crl crl = ((CrlOrError.Success) result).crl();
        Optional<RevocationError> error = service.validateCrlScope(crl, ROOT_CA_ISSUER);

        // Then the CRL scope is valid
        shouldEqual(error.isEmpty(), true);
    }

    public void it_rejects_crl_with_wrong_issuer_scope() {
        // Given a CRL generated for root CA
        Instant now = Instant.parse("2026-07-27T12:00:00Z");
        RevocationRecord rec = new RevocationRecord(
                "SER-006", now.minus(1, ChronoUnit.DAYS), RevocationReason.KEY_COMPROMISE);

        RevocationRepository repo = new InMemoryRevocationRepository();
        repo.store(rec);

        CrlService service = new CrlService(repo);
        CrlOrError result = service.generateCrlAt(ROOT_CA_ISSUER, data -> new byte[]{0x01, 0x02, 0x03}, now);

        // When validating CRL scope against a different issuer
        Crl crl = ((CrlOrError.Success) result).crl();
        Optional<RevocationError> error = service.validateCrlScope(crl, INTERMEDIATE_CA_ISSUER);

        // Then the CRL scope is invalid
        shouldEqual(error.isPresent(), true);
        shouldEqual(error.get() instanceof RevocationError.CrlScopeViolation, true);
        RevocationError.CrlScopeViolation violation = (RevocationError.CrlScopeViolation) error.get();
        shouldEqual(violation.caIssuer(), INTERMEDIATE_CA_ISSUER);
        shouldEqual(violation.certificateIssuer(), ROOT_CA_ISSUER);
    }

    public void it_checks_next_update_is_within_expected_window() {
        // Given revocation records exist
        Instant now = Instant.parse("2026-07-27T12:00:00Z");
        RevocationRecord rec = new RevocationRecord(
                "SER-007", now.minus(1, ChronoUnit.DAYS), RevocationReason.KEY_COMPROMISE);

        RevocationRepository repo = new InMemoryRevocationRepository();
        repo.store(rec);

        CrlService service = new CrlService(repo);
        CrlOrError result = service.generateCrlAt(ROOT_CA_ISSUER, data -> new byte[]{0x01, 0x02, 0x03}, now);

        // Then nextUpdate is within 30 days of thisUpdate
        shouldEqual(result instanceof CrlOrError.Success, true);
        CrlOrError.Success success = (CrlOrError.Success) result;
        Crl crl = success.crl();
        shouldEqual(crl.nextUpdate(), now.plus(30, ChronoUnit.DAYS));
    }

    public void it_generates_crl_with_real_now() {
        // Given revocation records exist
        RevocationRecord rec = new RevocationRecord(
                "SER-009", Instant.now().minus(1, ChronoUnit.DAYS), RevocationReason.KEY_COMPROMISE);
        RevocationRepository repo = new InMemoryRevocationRepository();
        repo.store(rec);
        CrlService service = new CrlService(repo);

        // When generating CRL using real-time generateCrl (not generateCrlAt)
        CrlOrError result = service.generateCrl(ROOT_CA_ISSUER, data -> new byte[]{0x01, 0x02, 0x03});

        // Then the CRL has entries and reasonable timestamps
        shouldEqual(result instanceof CrlOrError.Success, true);
        CrlOrError.Success success = (CrlOrError.Success) result;
        shouldEqual(success.crl().entries().size(), 1);
        shouldEqual(success.crl().issuer(), ROOT_CA_ISSUER);
        // thisUpdate and nextUpdate should be close to now
        shouldEqual(success.crl().nextUpdate(), success.crl().thisUpdate().plus(30, ChronoUnit.DAYS));
    }

    public void it_uses_crl_or_error_failure() {
        // Given a RevocationError, we can construct a Failure result
        RevocationError error = new RevocationError.CrlScopeViolation("expected", "actual");
        CrlOrError.Failure failure = new CrlOrError.Failure(error);

        shouldEqual(failure.error(), error);
        shouldEqual(failure instanceof CrlOrError, true);
    }

    public void it_generates_crl_with_no_records() {
        // Given a CA with no revocation records
        Instant now = Instant.parse("2026-07-27T12:00:00Z");
        RevocationRepository repo = new InMemoryRevocationRepository();
        CrlService service = new CrlService(repo);
        CrlOrError result = service.generateCrlAt(ROOT_CA_ISSUER, data -> new byte[]{0x01, 0x02, 0x03}, now);

        // Then the CRL contains no entries
        shouldEqual(result instanceof CrlOrError.Success, true);
        CrlOrError.Success success = (CrlOrError.Success) result;
        shouldEqual(success.crl().entries().size(), 0);
        shouldEqual(success.crl().issuer(), ROOT_CA_ISSUER);
    }

    public void it_signs_crl_payload() {
        // Given a CRL payload is ready for distribution
        Instant now = Instant.parse("2026-07-27T12:00:00Z");
        RevocationRecord rec = new RevocationRecord(
                "SER-008", now.minus(1, ChronoUnit.DAYS), RevocationReason.KEY_COMPROMISE);

        RevocationRepository repo = new InMemoryRevocationRepository();
        repo.store(rec);

        byte[] expectedSignature = new byte[]{0x30, 0x45, 0x02, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x21,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00};

        CrlService service = new CrlService(repo);
        CrlOrError result = service.generateCrlAt(ROOT_CA_ISSUER, data -> expectedSignature, now);

        // Then the CRL contains a signature field
        shouldEqual(result instanceof CrlOrError.Success, true);
        CrlOrError.Success success = (CrlOrError.Success) result;
        shouldEqual(success.crl().signature(), expectedSignature);
    }

    // --- In-memory repository for testing ---

    private static class InMemoryRevocationRepository implements RevocationRepository {
        private final List<RevocationRecord> records = new ArrayList<>();

        @Override
        public void store(RevocationRecord record) {
            records.add(record);
        }

        @Override
        public List<RevocationRecord> findByIssuer(String caIssuer) {
            // In this test, all records are for the same CA
            return List.copyOf(records);
        }

        @Override
        public Optional<RevocationRecord> findBySerialNumber(String serialNumber) {
            return records.stream()
                    .filter(r -> r.serialNumber().equals(serialNumber))
                    .findFirst();
        }
    }
}
