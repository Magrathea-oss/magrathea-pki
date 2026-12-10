package spec.com.magrathea.trustengine.x509.certificate.revocation;

import com.magrathea.trustengine.x509.certificate.revocation.CrlEntry;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationReason;
import java.math.BigInteger;
import java.time.Instant;

public class CrlEntrySpec extends CrlEntrySpecSupport {

    public void it_requires_a_serial_number_revocation_time_and_reason() {
        BigInteger serial = BigInteger.valueOf(42);
        Instant revocationDate = Instant.parse("2026-10-21T12:00:00Z");
        RevocationReason reason = RevocationReason.KEY_COMPROMISE;

        shouldThrow(NullPointerException.class).during(() -> new CrlEntry(null, revocationDate, reason));
        shouldThrow(NullPointerException.class).during(() -> new CrlEntry(serial, null, reason));
        shouldThrow(NullPointerException.class).during(() -> new CrlEntry(serial, revocationDate, null));
    }
}
