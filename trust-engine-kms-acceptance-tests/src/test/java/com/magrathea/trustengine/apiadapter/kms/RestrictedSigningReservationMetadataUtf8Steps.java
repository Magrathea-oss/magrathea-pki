package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.magrathea.trustengine.application.kms.signing.SigningJournalIntegrityException;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Instant;

/** Probes strict text handling at the persisted signing-reservation metadata boundary. */
public final class RestrictedSigningReservationMetadataUtf8Steps {
    private static final String RESERVATION_SEGMENTS =
            "com.magrathea.trustengine.infrastructure.kms.signing.journal.RestrictedSigningReservationSegments";
    private byte[] malformedMetadata;
    private Object parsedMetadata;
    private Throwable parsingFailure;
    private byte[] encodedMetadata;
    private Throwable encodingFailure;
    private SigningResultJournalKeys malformedKeys;
    private Object malformedAllocation;
    private Object primaryRole;

    @Given("a restricted signing reservation metadata record contains malformed UTF-8 in its key identifier")
    public void malformedPersistedKeyIdentifier() throws IOException {
        Class<?> segments = segmentsClass();
        int slotBytes = staticInt(segments, "SLOT_BYTES");
        int metadataOffset = staticInt(segments, "METADATA_OFFSET");
        malformedMetadata = new byte[slotBytes];
        ByteBuffer stored = ByteBuffer.wrap(malformedMetadata);
        stored.position(metadataOffset);
        stored.putInt(0x4d535241).putShort((short) 2).putShort((short) 5).putInt(128);
        writeBounded(stored, new byte[] {(byte) 0xc3, 0x28});
        writeBounded(stored, "c2lnbmluZy1vcC0wMDAwMQ".getBytes(StandardCharsets.US_ASCII));
        writeBounded(stored, new byte[32]);
        writeBounded(stored, "a".repeat(64).getBytes(StandardCharsets.US_ASCII));
        writeBounded(stored, new byte[] {1});
    }

    @When("infrastructure parses the restricted signing reservation metadata")
    public void parseReservationMetadata() {
        try {
            Method parser = segmentsClass().getDeclaredMethod("rawMetadataBytes", byte[].class);
            parser.setAccessible(true);
            parsedMetadata = parser.invoke(null, malformedMetadata);
        } catch (InvocationTargetException failure) {
            parsingFailure = failure.getCause();
        } catch (ReflectiveOperationException failure) {
            throw new AssertionError("Cannot invoke reservation metadata parser", failure);
        }
    }

    @Then("reservation metadata parsing fails closed with typed signing error {string}")
    public void malformedPersistedKeyIdentifierIsRejected(String expectedReason) {
        SigningJournalIntegrityException integrity =
                assertInstanceOf(SigningJournalIntegrityException.class, parsingFailure);
        assertEquals(expectedReason, integrity.reason());
        assertNull(parsedMetadata);
    }

    @Given("the restricted signing reservation key identifier contains an unpaired high surrogate")
    public void malformedKeyIdentifierText() throws ReflectiveOperationException {
        String keyIdentifier = "journal-key-" + (char) 0xd800;
        malformedKeys = keys(keyIdentifier);
        malformedAllocation = allocation(keyIdentifier);
        Class<?> roleType = Class.forName(RESERVATION_SEGMENTS + "$Role");
        primaryRole = java.util.Arrays.stream(roleType.getEnumConstants())
                .filter(role -> role.toString().equals("PRIMARY"))
                .findFirst()
                .orElseThrow();
    }

    @When("infrastructure encodes restricted signing reservation metadata")
    public void encodeReservationMetadata() {
        try {
            Class<?> roleType = Class.forName(RESERVATION_SEGMENTS + "$Role");
            Method encoder = segmentsClass().getDeclaredMethod(
                    "metadata", malformedAllocation.getClass(), SigningResultJournalKeys.class, roleType);
            encoder.setAccessible(true);
            encodedMetadata = (byte[]) encoder.invoke(
                    null, malformedAllocation, malformedKeys, primaryRole);
        } catch (InvocationTargetException failure) {
            encodingFailure = failure.getCause();
        } catch (ReflectiveOperationException failure) {
            throw new AssertionError("Cannot invoke reservation metadata encoder", failure);
        }
    }

    @Then("strict key identifier encoding fails before persistence")
    public void malformedKeyIdentifierEncodingIsRejected() {
        assertInstanceOf(IOException.class, encodingFailure);
        assertNull(encodedMetadata);
    }

    private static SigningResultJournalKeys keys(String keyIdentifier) {
        byte[] encryptionKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        byte[] bindingKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        bindingKey[0] = 1;
        return new SigningResultJournalKeys(keyIdentifier, encryptionKey, bindingKey);
    }

    private static Object allocation(String keyIdentifier) throws ReflectiveOperationException {
        Class<?> allocationType = Class.forName(RESERVATION_SEGMENTS + "$Allocation");
        Constructor<?> constructor = allocationType.getDeclaredConstructor(
                String.class, SigningOperationId.class, String.class, byte[].class,
                int.class, String.class, Instant.class);
        constructor.setAccessible(true);
        return constructor.newInstance("a".repeat(64),
                new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ"),
                keyIdentifier, new byte[32], 128, "b".repeat(64), null);
    }

    private static Class<?> segmentsClass() {
        try {
            return Class.forName(RESERVATION_SEGMENTS);
        } catch (ClassNotFoundException missing) {
            throw new AssertionError("Reservation metadata adapter is unavailable", missing);
        }
    }

    private static int staticInt(Class<?> type, String name) {
        try {
            Field field = type.getDeclaredField(name);
            field.setAccessible(true);
            return field.getInt(null);
        } catch (ReflectiveOperationException failure) {
            throw new AssertionError("Cannot read reservation metadata layout", failure);
        }
    }

    private static void writeBounded(ByteBuffer output, byte[] value) {
        output.putShort((short) value.length).put(value);
    }
}
