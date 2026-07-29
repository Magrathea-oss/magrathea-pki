package spec.com.magrathea.trustengine.x509.distribution;

import com.magrathea.trustengine.x509.distribution.CertificateDistributionService;
import com.magrathea.trustengine.x509.distribution.CertificateEncoding;
import com.magrathea.trustengine.x509.distribution.CertificateRepository;
import com.magrathea.trustengine.x509.distribution.DownloadResult;
import com.magrathea.trustengine.x509.distribution.DistributionError;
import com.magrathea.trustengine.x509.distribution.ChainFormat;
import com.magrathea.trustengine.x509.distribution.CertificateDownloadRequest;
import com.magrathea.trustengine.x509.distribution.CertificateChainRequest;

import java.util.List;
import java.util.Optional;

public class CertificateDistributionServiceSpec extends CertificateDistributionServiceSpecSupport {

    private static final byte[] CERT_DER = new byte[]{
            0x30, (byte) 0x82, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    private static final byte[] CA_CERT_DER = new byte[]{
            0x30, (byte) 0x82, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };

    public void it_downloads_certificate_in_der_format() {
        CertificateRepository repository = new CertificateRepository() {
            @Override
            public Optional<byte[]> findBySerial(String serialNumber) {
                return Optional.of(CERT_DER);
            }

            @Override
            public Optional<List<byte[]>> findIssuerChain(String serialNumber) {
                return Optional.empty();
            }
        };
        CertificateDistributionService service = new CertificateDistributionService(repository);

        CertificateDownloadRequest request = new CertificateDownloadRequest("SERIAL-001", CertificateEncoding.DER);
        DownloadResult result = service.downloadCertificate(request);

        shouldHaveType(result, DownloadResult.Success.class);
        byte[] data = ((DownloadResult.Success) result).data();
        shouldEqual(data, CERT_DER);
    }

    public void it_downloads_certificate_in_pem_format() {
        CertificateRepository repository = new CertificateRepository() {
            @Override
            public Optional<byte[]> findBySerial(String serialNumber) {
                return Optional.of(CERT_DER);
            }

            @Override
            public Optional<List<byte[]>> findIssuerChain(String serialNumber) {
                return Optional.empty();
            }
        };
        CertificateDistributionService service = new CertificateDistributionService(repository);

        CertificateDownloadRequest request = new CertificateDownloadRequest("SERIAL-001", CertificateEncoding.PEM);
        DownloadResult result = service.downloadCertificate(request);

        shouldHaveType(result, DownloadResult.Success.class);
        byte[] data = ((DownloadResult.Success) result).data();
        String pem = new String(data, java.nio.charset.StandardCharsets.UTF_8);
        shouldContain(pem, "-----BEGIN CERTIFICATE-----");
        shouldContain(pem, "-----END CERTIFICATE-----");
    }

    public void it_assemble_certificate_chain_in_pem_bundle_format() {
        CertificateRepository repository = new CertificateRepository() {
            @Override
            public Optional<byte[]> findBySerial(String serialNumber) {
                return Optional.of(CERT_DER);
            }

            @Override
            public Optional<List<byte[]>> findIssuerChain(String serialNumber) {
                return Optional.of(List.of(CA_CERT_DER));
            }
        };
        CertificateDistributionService service = new CertificateDistributionService(repository);

        CertificateChainRequest request = new CertificateChainRequest("SERIAL-001", ChainFormat.PEM_BUNDLE);
        DownloadResult result = service.downloadCertificateChain(request);

        shouldHaveType(result, DownloadResult.Success.class);
        byte[] data = ((DownloadResult.Success) result).data();
        String bundle = new String(data, java.nio.charset.StandardCharsets.UTF_8);
        shouldContain(bundle, "-----BEGIN CERTIFICATE-----");
        shouldContain(bundle, "-----END CERTIFICATE-----");
    }

    public void it_assemble_certificate_chain_in_pkcs7_format() {
        CertificateRepository repository = new CertificateRepository() {
            @Override
            public Optional<byte[]> findBySerial(String serialNumber) {
                return Optional.of(CERT_DER);
            }

            @Override
            public Optional<List<byte[]>> findIssuerChain(String serialNumber) {
                return Optional.of(List.of(CA_CERT_DER));
            }
        };
        CertificateDistributionService service = new CertificateDistributionService(repository);

        CertificateChainRequest request = new CertificateChainRequest("SERIAL-001", ChainFormat.PKCS7_CERTIFICATE_CHAIN);
        DownloadResult result = service.downloadCertificateChain(request);

        shouldHaveType(result, DownloadResult.Success.class);
        byte[] data = ((DownloadResult.Success) result).data();
        // PKCS#7 wrapper should start with PKCS7 content-type OID
        shouldEqual(data[0], (byte) 0x30); // SEQUENCE
        shouldEqual(data[1] & 0xFF, 0x82); // long-form length
    }

    public void it_returns_certificate_not_found_error() {
        CertificateRepository repository = new CertificateRepository() {
            @Override
            public Optional<byte[]> findBySerial(String serialNumber) {
                return Optional.empty();
            }

            @Override
            public Optional<List<byte[]>> findIssuerChain(String serialNumber) {
                return Optional.empty();
            }
        };
        CertificateDistributionService service = new CertificateDistributionService(repository);

        CertificateDownloadRequest request = new CertificateDownloadRequest("SERIAL-MISSING", CertificateEncoding.DER);
        DownloadResult result = service.downloadCertificate(request);

        shouldHaveType(result, DownloadResult.Failure.class);
        DistributionError error = ((DownloadResult.Failure) result).error();
        shouldHaveType(error, DistributionError.CertificateNotFound.class);
    }

    public void it_returns_ca_certificate_not_found_error() {
        CertificateRepository repository = new CertificateRepository() {
            @Override
            public Optional<byte[]> findBySerial(String serialNumber) {
                return Optional.of(CERT_DER);
            }

            @Override
            public Optional<List<byte[]>> findIssuerChain(String serialNumber) {
                return Optional.empty();
            }
        };
        CertificateDistributionService service = new CertificateDistributionService(repository);

        CertificateChainRequest request = new CertificateChainRequest("SERIAL-001", ChainFormat.PEM_BUNDLE);
        DownloadResult result = service.downloadCertificateChain(request);

        shouldHaveType(result, DownloadResult.Failure.class);
        DistributionError error = ((DownloadResult.Failure) result).error();
        shouldHaveType(error, DistributionError.CaCertificateNotFound.class);
    }

    public void it_returns_certificate_not_found_for_chain_request() {
        CertificateRepository repository = new CertificateRepository() {
            @Override
            public Optional<byte[]> findBySerial(String serialNumber) {
                return Optional.empty();
            }

            @Override
            public Optional<List<byte[]>> findIssuerChain(String serialNumber) {
                return Optional.of(List.of(CA_CERT_DER));
            }
        };
        CertificateDistributionService service = new CertificateDistributionService(repository);

        CertificateChainRequest request = new CertificateChainRequest("SERIAL-MISSING", ChainFormat.PEM_BUNDLE);
        DownloadResult result = service.downloadCertificateChain(request);

        shouldHaveType(result, DownloadResult.Failure.class);
        DistributionError error = ((DownloadResult.Failure) result).error();
        shouldHaveType(error, DistributionError.CertificateNotFound.class);
    }
}
