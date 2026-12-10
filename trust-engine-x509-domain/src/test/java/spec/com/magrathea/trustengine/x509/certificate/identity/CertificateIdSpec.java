package spec.com.magrathea.trustengine.x509.certificate.identity;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import java.math.BigInteger;

public class CertificateIdSpec extends CertificateIdSpecSupport {

    public void it_preserves_issuer_and_serial() {
        CaId issuer = CaId.random();
        BigInteger serial = BigInteger.valueOf(42);

        shouldBeARecord();
        beConstructedWith(issuer, serial);

        issuer().shouldReturn(issuer);
        serial().shouldReturn(serial);
    }

    public void it_rejects_null_issuer() {
        BigInteger serial = BigInteger.valueOf(42);
        beConstructedWith((CaId) null, serial);

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_null_serial() {
        CaId issuer = CaId.random();
        beConstructedWith(issuer, (BigInteger) null);

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_zero_serial() {
        CaId issuer = CaId.random();
        beConstructedWith(issuer, BigInteger.ZERO);

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_negative_serial() {
        CaId issuer = CaId.random();
        beConstructedWith(issuer, BigInteger.valueOf(-1));

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    /** D-M2-02: X.509 positive serials must fit within the RFC 5280 20-octet ceiling. */
    public void it_limits_positive_serials_to_twenty_octets() {
        CaId issuer = CaId.random();
        BigInteger maximum = BigInteger.ONE.shiftLeft(159).subtract(BigInteger.ONE);
        CertificateId atLimit = new CertificateId(issuer, maximum);
        shouldEqual(atLimit.serial(), maximum);

        boolean rejected = false;
        try {
            new CertificateId(issuer, BigInteger.ONE.shiftLeft(159));
        } catch (IllegalArgumentException invalidSerial) {
            rejected = true;
        }
        shouldEqual(rejected, true);
    }

    public void it_matches_equality_for_same_issuer_and_serial() {
        CaId issuer = CaId.random();
        BigInteger serial = BigInteger.valueOf(42);

        CertificateId first = new CertificateId(issuer, serial);
        CertificateId second = new CertificateId(issuer, serial);

        shouldEqual(first, second);
        shouldEqual(first.hashCode(), second.hashCode());
    }

    public void it_does_not_match_for_different_serial_same_issuer() {
        CaId issuer = CaId.random();

        CertificateId first = new CertificateId(issuer, BigInteger.valueOf(1));
        CertificateId second = new CertificateId(issuer, BigInteger.valueOf(2));

        shouldNotEqual(first, second);
    }

    public void it_does_not_match_for_different_issuer_same_serial() {
        BigInteger serial = BigInteger.valueOf(42);

        CertificateId first = new CertificateId(CaId.random(), serial);
        CertificateId second = new CertificateId(CaId.random(), serial);

        shouldNotEqual(first, second);
    }

    public void it_maintains_hashCode_consistency_with_equals() {
        CaId issuer = CaId.random();
        BigInteger serial = BigInteger.valueOf(42);

        CertificateId instance = new CertificateId(issuer, serial);
        CertificateId same = new CertificateId(issuer, serial);
        CertificateId differentIssuer = new CertificateId(CaId.random(), serial);
        CertificateId differentSerial = new CertificateId(issuer, BigInteger.valueOf(43));

        shouldEqual(instance.hashCode(), same.hashCode());
        shouldNotEqual(instance.hashCode(), differentIssuer.hashCode());
        shouldNotEqual(instance.hashCode(), differentSerial.hashCode());
    }
}
