package com.magrathea.trustengine.application.x509.certificate.csr;

/** CSR proof input containing one PEM or DER document and an optional expected profile revision. */
public record ValidateCsrCommand(byte[] rawBytes, String expectedProfileRevision) {
    public ValidateCsrCommand {
        rawBytes = rawBytes.clone();
    }

    @Override
    public byte[] rawBytes() {
        return rawBytes.clone();
    }
}
