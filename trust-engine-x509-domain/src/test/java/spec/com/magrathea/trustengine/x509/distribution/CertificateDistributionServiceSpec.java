package spec.com.magrathea.trustengine.x509.distribution;

import com.magrathea.trustengine.x509.distribution.CertificateDistributionService;
import com.magrathea.trustengine.x509.distribution.CertificateDownloadRequest;
import com.magrathea.trustengine.x509.distribution.CertificateEncoding;
import com.magrathea.trustengine.x509.distribution.CertificateRepository;
import com.magrathea.trustengine.x509.distribution.DistributionError;
import com.magrathea.trustengine.x509.distribution.DownloadResult;
import java.util.Optional;

public class CertificateDistributionServiceSpec extends CertificateDistributionServiceSpecSupport {

    private static final byte[] CERTIFICATE = {0x30, 0x01, 0x00};

    public void it_returns_the_stored_der_certificate_unchanged() {
        CertificateDistributionService service = new CertificateDistributionService(
                serial -> Optional.of(CERTIFICATE));

        DownloadResult result = service.downloadCertificate(
                new CertificateDownloadRequest("SERIAL-001", CertificateEncoding.DER));

        shouldHaveType(result, DownloadResult.Success.class);
        shouldEqual(((DownloadResult.Success) result).data(), CERTIFICATE);
    }

    public void it_returns_pem_wrapped_certificate_content() {
        CertificateDistributionService service = new CertificateDistributionService(
                serial -> Optional.of(CERTIFICATE));

        DownloadResult result = service.downloadCertificate(
                new CertificateDownloadRequest("SERIAL-001", CertificateEncoding.PEM));

        shouldHaveType(result, DownloadResult.Success.class);
        String pem = new String(((DownloadResult.Success) result).data(), java.nio.charset.StandardCharsets.UTF_8);
        shouldContain(pem, "-----BEGIN CERTIFICATE-----");
        shouldContain(pem, "-----END CERTIFICATE-----");
    }

    public void it_returns_a_typed_error_for_an_unknown_certificate() {
        CertificateRepository repository = serial -> Optional.empty();
        CertificateDistributionService service = new CertificateDistributionService(repository);

        DownloadResult result = service.downloadCertificate(
                new CertificateDownloadRequest("SERIAL-MISSING", CertificateEncoding.DER));

        shouldHaveType(result, DownloadResult.Failure.class);
        shouldHaveType(((DownloadResult.Failure) result).error(), DistributionError.CertificateNotFound.class);
    }
}
