package com.magrathea.trustengine.x509.ca.hierarchy;

import com.magrathea.trustengine.kms.key.KeyHandle;

public sealed interface CaHierarchyError {
    record ParentIsNotCa(CaIdentity parentIdentity) implements CaHierarchyError {}
    record ParentCertificateExpired(CaIdentity parentIdentity) implements CaHierarchyError {}
    record CaKeyNotFound(KeyHandle caKeyHandle) implements CaHierarchyError {}
}

