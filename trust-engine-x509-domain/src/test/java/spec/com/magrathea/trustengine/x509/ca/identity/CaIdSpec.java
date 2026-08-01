package spec.com.magrathea.trustengine.x509.ca.identity;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import java.util.UUID;

public class CaIdSpec extends CaIdSpecSupport {

    public void it_creates_random_ca_id() {
        beConstructedThrough("random");

        shouldHaveType(CaId.class);
        shouldNotBe(subject().id(), (Object) null);
    }

    public void it_creates_random_ca_id_with_valid_uuid() {
        beConstructedThrough("random");

        UUID id = subject().id();
        shouldEqual(id.version(), 4);
    }

    public void it_reconstructs_ca_id_from_string() {
        UUID original = UUID.randomUUID();
        String uuidString = original.toString();

        beConstructedThrough("fromString", uuidString);

        shouldEqual(subject().id(), original);
    }

    public void it_rejects_null_fromString() {
        beConstructedThrough("fromString", (String) null);

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_invalid_uuid_string() {
        beConstructedThrough("fromString", "not-a-uuid");

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_empty_string() {
        beConstructedThrough("fromString", "");

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_matches_equality_for_same_uuid() {
        UUID id = UUID.randomUUID();

        beConstructedThrough("fromString", id.toString());
        CaId first = subject();
        CaId second = CaId.fromString(id.toString());

        shouldEqual(first, second);
        shouldEqual(first.hashCode(), second.hashCode());
    }

    public void it_does_not_match_for_different_uuid() {
        beConstructedThrough("random");
        CaId first = subject();
        CaId second = CaId.random();

        shouldNotEqual(first, second);
    }

    public void it_maintains_hashCode_consistency() {
        UUID id = UUID.randomUUID();

        beConstructedThrough("fromString", id.toString());
        CaId instance = subject();
        CaId same = CaId.fromString(id.toString());
        CaId different = CaId.random();

        shouldEqual(instance.hashCode(), same.hashCode());
        shouldNotEqual(instance.hashCode(), different.hashCode());
    }
}
