package com.magrathea.trustengine.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;

public sealed interface CaHierarchyError {
    record IdentityMustBeIntermediate(CaIdentity identity) implements CaHierarchyError {}
    record ParentIsNotCa(CaIdentity parentIdentity) implements CaHierarchyError {}
    record ParentCertificateExpired(CaIdentity parentIdentity) implements CaHierarchyError {}
    record PathLengthExceeded(
            CaIdentity parentIdentity,
            int requestedPathLength,
            int maximumPathLength) implements CaHierarchyError {}
    record CaKeyNotFound(SigningKeyReference caKeyReference) implements CaHierarchyError {}
}

