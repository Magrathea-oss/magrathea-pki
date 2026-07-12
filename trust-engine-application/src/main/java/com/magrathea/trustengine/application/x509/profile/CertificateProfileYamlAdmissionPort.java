package com.magrathea.trustengine.application.x509.profile;

public interface CertificateProfileYamlAdmissionPort {
    CertificateProfileAdmissionResult admit(byte[] retainedYamlBytes);
}
