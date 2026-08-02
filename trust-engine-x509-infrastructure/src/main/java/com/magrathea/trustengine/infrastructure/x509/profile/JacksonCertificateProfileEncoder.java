package com.magrathea.trustengine.infrastructure.x509.profile;

import com.magrathea.trustengine.application.x509.profile.CertificateProfileEncoderPort;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import reactor.core.publisher.Mono;
import tools.jackson.core.JsonGenerator;
import tools.jackson.databind.SerializationContext;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.module.SimpleModule;
import tools.jackson.databind.ser.std.StdSerializer;

/**
 * Jackson 3.x adapter that encodes a {@link CertificateProfile} into canonical JSON.
 *
 * <p>Implements {@link CertificateProfileEncoderPort} by delegating to
 * {@link tools.jackson.databind.json.JsonMapper} with a custom serializer
 * that produces the canonical JSON format required for identity derivation
 * and integrity verification.
 *
 * <p>Format: extract → delegate → response.
 * The adapter receives the domain record, delegates to Jackson for
 * serialization, and returns the canonical JSON string.
 */
public final class JacksonCertificateProfileEncoder implements CertificateProfileEncoderPort {

    private final JsonMapper mapper;

    public JacksonCertificateProfileEncoder() {
        this.mapper = JsonMapper.builder()
                .addModule(certificateProfileModule())
                .build();
    }

    @Override
    public Mono<String> encodeCanonicalJson(CertificateProfile profile) {
        return Mono.fromCallable(() -> mapper.writeValueAsString(profile));
    }

    private static SimpleModule certificateProfileModule() {
        SimpleModule module = new SimpleModule("CertificateProfileCanonicalJson");
        module.addSerializer(CertificateProfile.class, new CertificateProfileSerializer());
        return module;
    }

    private static final class CertificateProfileSerializer
            extends StdSerializer<CertificateProfile> {

        CertificateProfileSerializer() {
            super(CertificateProfile.class);
        }

        @Override
        public void serialize(CertificateProfile value, JsonGenerator generator,
                              SerializationContext provider) {
            try {
                generator.writeStartObject();
                writeBasicConstraints(generator, value);
                writeExtendedKeyUsages(generator, value);
                writeKeyUsages(generator, value);
                writePublicKeyAlgorithms(generator, value);
                generator.writeStringProperty("subjectTemplate",
                        value.subjectTemplate().value());
                generator.writeNumberProperty("validityDays",
                        value.validityDays().value());
                generator.writeEndObject();
            } catch (Exception e) {
                throw new RuntimeException("Failed to encode CertificateProfile", e);
            }
        }

        private void writeBasicConstraints(JsonGenerator generator, CertificateProfile value) {
            try {
                generator.writeFieldName("basicConstraints");
                generator.writeStartObject();
                generator.writeBooleanProperty("ca", value.basicConstraints().ca());
                generator.writeNumberProperty("pathLength",
                        value.basicConstraints().pathLength());
                generator.writeEndObject();
            } catch (Exception e) {
                throw new RuntimeException("Failed to encode basicConstraints", e);
            }
        }

        private void writeExtendedKeyUsages(JsonGenerator generator, CertificateProfile value) {
            try {
                generator.writeFieldName("extendedKeyUsages");
                generator.writeStartArray();
                for (var eku : value.extendedKeyUsages()) {
                    generator.writeString(eku.wireToken());
                }
                generator.writeEndArray();
            } catch (Exception e) {
                throw new RuntimeException("Failed to encode extendedKeyUsages", e);
            }
        }

        private void writeKeyUsages(JsonGenerator generator, CertificateProfile value) {
            try {
                generator.writeFieldName("keyUsages");
                generator.writeStartArray();
                for (var ku : value.keyUsages()) {
                    generator.writeString(ku.wireToken());
                }
                generator.writeEndArray();
            } catch (Exception e) {
                throw new RuntimeException("Failed to encode keyUsages", e);
            }
        }

        private void writePublicKeyAlgorithms(JsonGenerator generator, CertificateProfile value) {
            try {
                generator.writeFieldName("publicKeyAlgorithms");
                generator.writeStartArray();
                for (var pka : value.publicKeyAlgorithms()) {
                    generator.writeString(pka.wireToken());
                }
                generator.writeEndArray();
            } catch (Exception e) {
                throw new RuntimeException("Failed to encode publicKeyAlgorithms", e);
            }
        }
    }
}
