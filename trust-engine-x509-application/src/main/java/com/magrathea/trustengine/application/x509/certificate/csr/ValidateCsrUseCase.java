package com.magrathea.trustengine.application.x509.certificate.csr;

import java.util.Objects;

/** Selects an admitted profile before verifying the CSR's original signature and embedded key. */
public final class ValidateCsrUseCase implements CsrValidationPort {
    private final CsrProofProfiles profiles;
    private final CsrSignatureValidationPort signatureValidationPort;

    public ValidateCsrUseCase(CsrProofProfiles profiles, CsrSignatureValidationPort signatureValidationPort) {
        this.profiles = Objects.requireNonNull(profiles, "profiles");
        this.signatureValidationPort = Objects.requireNonNull(signatureValidationPort, "signatureValidationPort");
    }

    @Override
    public CsrValidationResult validate(ValidateCsrCommand command) {
        Objects.requireNonNull(command, "command");
        try {
            var profile = profiles.selected()
                    .filter(selected -> command.expectedProfileRevision() == null
                            || selected.revision().equals(command.expectedProfileRevision()))
                    .orElseThrow(CsrError.ProfileUnavailable::new);
            signatureValidationPort.verify(command.rawBytes(), profile.suite());
            return new CsrValidationResult.Success(profile.revision());
        } catch (CsrError failure) {
            return new CsrValidationResult.Failure(failure);
        }
    }
}
