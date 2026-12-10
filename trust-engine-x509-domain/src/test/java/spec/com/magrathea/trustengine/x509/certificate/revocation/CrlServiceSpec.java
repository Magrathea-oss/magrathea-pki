package spec.com.magrathea.trustengine.x509.certificate.revocation;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import com.magrathea.trustengine.x509.certificate.revocation.Crl;
import com.magrathea.trustengine.x509.certificate.revocation.CrlEntry;
import com.magrathea.trustengine.x509.certificate.revocation.CrlService;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationError;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationReason;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationRecord;
import java.math.BigInteger;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;

public class CrlServiceSpec extends CrlServiceSpecSupport {

    private static final CaId ROOT_CA_ID = CaId.fromString("00000000-0000-0000-0000-000000000001");
    private static final CaId INTERMEDIATE_CA_ID = CaId.fromString("00000000-0000-0000-0000-000000000002");

    private Crl generate(CaId issuerId, Instant now, List<RevocationRecord> records) {
        return new CrlService().generateCrlAt(issuerId, records, now);
    }

    private static CertificateId certificateId(CaId issuer, long serial) {
        return CertificateId.of(issuer, BigInteger.valueOf(serial));
    }

    public void it_generates_crl_with_revoked_certificates() {
        Instant now = Instant.parse("2026-07-27T12:00:00Z");
        List<RevocationRecord> records = List.of(
                new RevocationRecord(certificateId(ROOT_CA_ID, 1), now.minus(1, ChronoUnit.DAYS),
                        RevocationReason.KEY_COMPROMISE),
                new RevocationRecord(certificateId(ROOT_CA_ID, 2), now.minus(2, ChronoUnit.DAYS),
                        RevocationReason.AFFILIATION_CHANGED));

        Crl crl = generate(ROOT_CA_ID, now, records);

        shouldEqual(crl.entries().size(), 2);
        shouldEqual(crl.issuerCaId(), ROOT_CA_ID);
        shouldEqual(crl.thisUpdate(), now);
    }

    public void it_generates_crl_entries_with_serial_number_revocation_date_and_reason() {
        Instant now = Instant.parse("2026-07-27T12:00:00Z");
        RevocationRecord record = new RevocationRecord(
                certificateId(ROOT_CA_ID, 3), now.minus(1, ChronoUnit.DAYS), RevocationReason.SUPERSEDED);

        CrlEntry entry = generate(ROOT_CA_ID, now, List.of(record)).entries().getFirst();

        shouldEqual(entry.serialNumber(), BigInteger.valueOf(3));
        shouldEqual(entry.revocationDate(), now.minus(1, ChronoUnit.DAYS));
        shouldEqual(entry.reasonCode(), RevocationReason.SUPERSEDED);
    }

    public void it_scopes_crl_facts_to_the_issuer_ca_identity() {
        Instant now = Instant.parse("2026-07-27T12:00:00Z");
        List<RevocationRecord> records = List.of(
                new RevocationRecord(certificateId(INTERMEDIATE_CA_ID, 101), now.minus(1, ChronoUnit.DAYS),
                        RevocationReason.KEY_COMPROMISE),
                new RevocationRecord(certificateId(ROOT_CA_ID, 101), now.minus(1, ChronoUnit.DAYS),
                        RevocationReason.AFFILIATION_CHANGED));

        Crl crl = generate(INTERMEDIATE_CA_ID, now, records);

        shouldEqual(crl.entries().size(), 1);
        shouldEqual(crl.entries().getFirst().serialNumber(), BigInteger.valueOf(101));
        shouldEqual(crl.entries().getFirst().reasonCode(), RevocationReason.KEY_COMPROMISE);
        shouldEqual(crl.issuerCaId(), INTERMEDIATE_CA_ID);
    }

    public void it_validates_crl_scope_by_ca_identity() {
        Instant now = Instant.parse("2026-07-27T12:00:00Z");
        Crl crl = generate(ROOT_CA_ID, now, List.of());

        Optional<RevocationError> error = new CrlService().validateCrlScope(crl, ROOT_CA_ID);

        shouldEqual(error.isEmpty(), true);
    }

    public void it_rejects_crl_with_wrong_issuer_scope() {
        Instant now = Instant.parse("2026-07-27T12:00:00Z");
        Crl crl = generate(ROOT_CA_ID, now, List.of());

        Optional<RevocationError> error = new CrlService().validateCrlScope(crl, INTERMEDIATE_CA_ID);

        shouldEqual(error.isPresent(), true);
        shouldEqual(error.get() instanceof RevocationError.CrlScopeViolation, true);
        RevocationError.CrlScopeViolation violation = (RevocationError.CrlScopeViolation) error.get();
        shouldEqual(violation.expectedIssuer(), INTERMEDIATE_CA_ID);
        shouldEqual(violation.actualIssuer(), ROOT_CA_ID);
    }

    public void it_checks_next_update_is_within_expected_window() {
        Instant now = Instant.parse("2026-07-27T12:00:00Z");
        Crl crl = generate(ROOT_CA_ID, now, List.of());

        shouldEqual(crl.nextUpdate(), now.plus(30, ChronoUnit.DAYS));
    }

    public void it_generates_crl_at_the_supplied_instant() {
        Instant now = Instant.parse("2026-07-27T12:00:00Z");
        RevocationRecord record = new RevocationRecord(
                certificateId(ROOT_CA_ID, 9), now.minus(1, ChronoUnit.DAYS), RevocationReason.KEY_COMPROMISE);

        Crl crl = generate(ROOT_CA_ID, now, List.of(record));

        shouldEqual(crl.entries().size(), 1);
        shouldEqual(crl.issuerCaId(), ROOT_CA_ID);
        shouldEqual(crl.thisUpdate(), now);
        shouldEqual(crl.nextUpdate(), now.plus(30, ChronoUnit.DAYS));
    }

    public void it_generates_crl_with_no_records() {
        Instant now = Instant.parse("2026-07-27T12:00:00Z");
        Crl crl = generate(ROOT_CA_ID, now, List.of());

        shouldEqual(crl.entries().size(), 0);
        shouldEqual(crl.issuerCaId(), ROOT_CA_ID);
    }
}
