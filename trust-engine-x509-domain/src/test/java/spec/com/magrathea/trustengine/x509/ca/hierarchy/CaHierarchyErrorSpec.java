package spec.com.magrathea.trustengine.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyError;
import com.magrathea.trustengine.x509.ca.hierarchy.CaIdentity;
import com.magrathea.trustengine.x509.ca.hierarchy.CaType;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;

public class CaHierarchyErrorSpec extends CaHierarchyErrorSpecSupport {

    public void it_creates_parent_is_not_ca_error() {
        CaIdentity parentIdentity = new CaIdentity(
                "CN=NonCA Entity,O=Test", CaType.INTERMEDIATE);
        CaHierarchyError error = new CaHierarchyError.ParentIsNotCa(parentIdentity);

        shouldEqual(error instanceof CaHierarchyError, true);
        shouldEqual(error instanceof CaHierarchyError.ParentIsNotCa, true);
        CaHierarchyError.ParentIsNotCa typed = (CaHierarchyError.ParentIsNotCa) error;
        shouldEqual(typed.parentIdentity(), parentIdentity);
    }

    public void it_creates_parent_certificate_expired_error() {
        CaIdentity parentIdentity = new CaIdentity(
                "CN=Expired Root CA,O=Test", CaType.ROOT);
        CaHierarchyError error = new CaHierarchyError.ParentCertificateExpired(parentIdentity);

        shouldEqual(error instanceof CaHierarchyError, true);
        shouldEqual(error instanceof CaHierarchyError.ParentCertificateExpired, true);
        CaHierarchyError.ParentCertificateExpired typed = (CaHierarchyError.ParentCertificateExpired) error;
        shouldEqual(typed.parentIdentity(), parentIdentity);
    }

    public void it_creates_ca_key_not_found_error() {
        SigningKeyReference keyReference = new SigningKeyReference("ca-key-001");
        CaHierarchyError error = new CaHierarchyError.CaKeyNotFound(keyReference);

        shouldEqual(error instanceof CaHierarchyError, true);
        shouldEqual(error instanceof CaHierarchyError.CaKeyNotFound, true);
        CaHierarchyError.CaKeyNotFound typed = (CaHierarchyError.CaKeyNotFound) error;
        shouldEqual(typed.caKeyReference(), keyReference);
    }
}
