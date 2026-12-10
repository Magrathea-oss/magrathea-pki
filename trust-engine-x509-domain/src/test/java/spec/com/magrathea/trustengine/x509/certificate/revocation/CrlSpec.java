package spec.com.magrathea.trustengine.x509.certificate.revocation;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.certificate.revocation.Crl;
import com.magrathea.trustengine.x509.certificate.revocation.CrlEntry;
import java.time.Instant;
import java.util.List;

public class CrlSpec extends CrlSpecSupport {
    public void it_preserves_issuer_and_update_window_and_entries() {
        CaId issuer = CaId.fromString("00000000-0000-0000-0000-000000000001");
        Instant thisUpdate = Instant.parse("2026-10-24T00:00:00Z");
        Instant nextUpdate = thisUpdate.plusSeconds(1);
        List<CrlEntry> entries = List.of();
        beConstructedWith(issuer, thisUpdate, nextUpdate, entries);

        issuerCaId().shouldReturn(issuer);
        thisUpdate().shouldReturn(thisUpdate);
        nextUpdate().shouldReturn(nextUpdate);
        entries().shouldReturn(entries);
    }

    public void it_rejects_next_update_equal_to_this_update() {
        Instant update = Instant.parse("2026-10-24T00:00:00Z");
        List<CrlEntry> entries = List.of();
        beConstructedWith(CaId.fromString("00000000-0000-0000-0000-000000000001"), update, update, entries);

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_next_update_before_this_update() {
        Instant thisUpdate = Instant.parse("2026-10-24T00:00:00Z");
        Instant nextUpdate = thisUpdate.minusSeconds(1);
        List<CrlEntry> entries = List.of();
        beConstructedWith(
                CaId.fromString("00000000-0000-0000-0000-000000000001"),
                thisUpdate,
                nextUpdate,
                entries);

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }
}
