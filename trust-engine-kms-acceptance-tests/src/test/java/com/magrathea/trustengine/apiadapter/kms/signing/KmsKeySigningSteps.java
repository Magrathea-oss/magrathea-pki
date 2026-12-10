package com.magrathea.trustengine.apiadapter.kms.signing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.signing.ContentSigningProviderPort;
import com.magrathea.trustengine.application.kms.signing.ContentVerificationResult;
import com.magrathea.trustengine.application.kms.custody.CustodiedKey;
import com.magrathea.trustengine.application.kms.lifecycle.KeyNotUsableException;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUsageDeniedException;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.signing.PrehashedDigestAlgorithm;
import com.magrathea.trustengine.application.kms.signing.PrehashedSigningProviderPort;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.signing.SignContentUseCase;
import com.magrathea.trustengine.application.kms.signing.SignPrehashedUseCase;
import com.magrathea.trustengine.application.kms.signing.VerifyContentUseCase;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentSigningAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentVerificationAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaPrehashedSigningAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.application.kms.signing.InvalidDigestLengthException;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

public class KmsKeySigningSteps {
    private KeyHandle keyHandle;
    private KeyHandle firstKeyHandle;
    private KeyHandle secondKeyHandle;
    private KeyMetadata metadata;
    private byte[] content;
    private byte[] digest;
    private byte[] digestBeforeSigning;
    private byte[] providerDigest;
    private PrehashedDigestAlgorithm digestAlgorithm;
    private RuntimeException denial;
    private Class<? extends RuntimeException> expectedDenialType;
    private KeyLifecycleState expectedLifecycleState;
    private int providerCalls;
    private PlainFileKeyStoreAdapter custody;
    private byte[] subjectPublicKeyInfo;
    private byte[] signature;
    private ContentVerificationResult verificationResult;

    @Given("an ENABLED key exists with algorithm EC_P256 and usages SIGN")
    public void enabledEcP256SigningKeyExists() {
        Path custodyDirectory = Path.of(
                System.getProperty("java.io.tmpdir"),
                "magrathea-content-signing-" + UUID.randomUUID());
        PlainFileKeyStoreConfiguration configuration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
        custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                configuration, () -> "content-signing-key");
        metadata = new KeyMetadata(
                KmsKeyAlgorithm.EC_P256,
                Set.of(KmsKeyUsage.SIGN),
                "content-signing-key",
                KeyLifecycleState.ENABLED,
                KeyOrigin.GENERATED,
                Instant.parse("2026-07-14T00:00:00Z"));
        CustodiedKey custodiedKey = custody.generateAndStore(metadata);
        keyHandle = custodiedKey.keyHandle();
        subjectPublicKeyInfo = custodiedKey.subjectPublicKeyInfo();
    }

    @Given("two different ENABLED EC_P256 keys exist with usages SIGN")
    public void twoDifferentEnabledEcP256SigningKeysExist() {
        Path custodyDirectory = Path.of(
                System.getProperty("java.io.tmpdir"),
                "magrathea-content-signing-mismatch-" + UUID.randomUUID());
        PlainFileKeyStoreConfiguration configuration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
        AtomicInteger handleSequence = new AtomicInteger();
        custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                configuration, () -> "content-signing-mismatch-key-" + handleSequence.incrementAndGet());

        CustodiedKey firstKey = custody.generateAndStore(new KeyMetadata(
                KmsKeyAlgorithm.EC_P256,
                Set.of(KmsKeyUsage.SIGN),
                "first-content-signing-key",
                KeyLifecycleState.ENABLED,
                KeyOrigin.GENERATED,
                Instant.parse("2026-07-14T00:00:00Z")));
        CustodiedKey secondKey = custody.generateAndStore(new KeyMetadata(
                KmsKeyAlgorithm.EC_P256,
                Set.of(KmsKeyUsage.SIGN),
                "second-content-signing-key",
                KeyLifecycleState.ENABLED,
                KeyOrigin.GENERATED,
                Instant.parse("2026-07-14T00:00:00Z")));
        firstKeyHandle = firstKey.keyHandle();
        secondKeyHandle = secondKey.keyHandle();

        assertNotEquals(firstKeyHandle, secondKeyHandle, "the two key handles must be distinct");
        assertFalse(
                MessageDigest.isEqual(
                        firstKey.subjectPublicKeyInfo(), secondKey.subjectPublicKeyInfo()),
                "the two keys must have distinct public key material");
    }

    @Given("an ENABLED EC_P256 key is available to the signing use case")
    public void enabledEcP256KeyIsAvailable() {
        keyHandle = new KeyHandle("usage-denied-signing-key");
        metadata = new KeyMetadata(
                KmsKeyAlgorithm.EC_P256,
                Set.of(),
                "usage-denied-signing-key",
                KeyLifecycleState.ENABLED,
                KeyOrigin.GENERATED,
                Instant.parse("2026-07-14T00:00:00Z"));
        expectedDenialType = KeyUsageDeniedException.class;
    }

    @Given("an EC_P256 key with usages SIGN is in lifecycle state {word}")
    public void signingKeyIsInLifecycleState(String stateToken) {
        expectedLifecycleState = KeyLifecycleState.findByWireToken(stateToken).orElseThrow();
        keyHandle = new KeyHandle("lifecycle-denied-signing-key-" + stateToken);
        metadata = new KeyMetadata(
                KmsKeyAlgorithm.EC_P256,
                Set.of(KmsKeyUsage.SIGN),
                "lifecycle-denied-signing-key",
                expectedLifecycleState,
                KeyOrigin.GENERATED,
                Instant.parse("2026-07-14T00:00:00Z"));
        expectedDenialType = KeyNotUsableException.class;
    }

    @Given("the key's effective allowed usages do not contain SIGN")
    public void signUsageIsAbsent() {
        assertFalse(metadata.usages().contains(KmsKeyUsage.SIGN));
    }

    @Given("the client content is the UTF-8 bytes of {string}")
    public void clientContentIsUtf8(String value) {
        content = value.getBytes(StandardCharsets.UTF_8);
    }

    @Given("the client has the UTF-8 content bytes of {string}")
    public void clientHasUtf8Content(String value) {
        clientContentIsUtf8(value);
    }

    @Given("the client has the SHA-256 digest of the UTF-8 bytes of {string}")
    public void clientHasSha256DigestOfUtf8Content(String value) throws Exception {
        content = value.getBytes(StandardCharsets.UTF_8);
        digest = MessageDigest.getInstance("SHA-256").digest(content);
        digestAlgorithm = PrehashedDigestAlgorithm.SHA_256;
    }

    @Given("the supplied digest is exactly {int} bytes")
    public void suppliedDigestHasExactLength(int expectedLength) {
        assertEquals(expectedLength, digest.length);
    }

    @Given("the client supplies {int} digest bytes labelled with digest algorithm SHA-256")
    public void clientSuppliesSha256DigestBytes(int digestLength) {
        digest = new byte[digestLength];
        digestAlgorithm = PrehashedDigestAlgorithm.SHA_256;
    }

    @Given("a DER ECDSA signature returned by signContent for that content and key")
    public void signatureReturnedByContentSigning() {
        clientCallsContentSigning();
    }

    @When("the client calls signContent using the key's KeyHandle and SHA-256-with-ECDSA")
    public void clientCallsContentSigning() {
        SignContentUseCase useCase = new SignContentUseCase(
                custody, new JcaContentSigningAdapter(custody));
        signature = useCase.signContent(
                keyHandle,
                ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                content);
    }

    @Given("a DER ECDSA signature returned by signContent for that content using the first key's KeyHandle")
    public void signatureReturnedByFirstKeyContentSigning() {
        SignContentUseCase signingUseCase = new SignContentUseCase(
                custody, new JcaContentSigningAdapter(custody));
        signature = signingUseCase.signContent(
                firstKeyHandle,
                ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                content);

        VerifyContentUseCase verificationUseCase = new VerifyContentUseCase(
                custody, new JcaContentVerificationAdapter(custody));
        assertSame(
                ContentVerificationResult.VALID,
                verificationUseCase.verifyContent(
                        firstKeyHandle,
                        ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                        content,
                        signature),
                "the signature must be valid for the first key before testing the key mismatch");
    }

    @When("the client calls verifyContent with the signature, content, key's KeyHandle, and SHA-256-with-ECDSA")
    public void clientCallsContentVerification() {
        VerifyContentUseCase useCase = new VerifyContentUseCase(
                custody, new JcaContentVerificationAdapter(custody));
        verificationResult = useCase.verifyContent(
                keyHandle,
                ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                content,
                signature);
    }

    @When("the client calls verifyContent with the signature, content, second key's KeyHandle, and SHA-256-with-ECDSA")
    public void clientCallsContentVerificationWithSecondKey() {
        VerifyContentUseCase useCase = new VerifyContentUseCase(
                custody, new JcaContentVerificationAdapter(custody));
        verificationResult = useCase.verifyContent(
                secondKeyHandle,
                ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                content,
                signature);
    }

    @When("the client attempts to call signContent using the key's KeyHandle and SHA-256-with-ECDSA")
    public void clientAttemptsContentSigning() {
        RecoveredCustodiedKey recovered = new RecoveredCustodiedKey(keyHandle, new byte[] {1}, metadata);
        RecoverableKeyCustodyPort metadataPort = new RecoverableKeyCustodyPort() {
            @Override
            public RecoveredCustodiedKey recoverCommitted(KeyHandle requestedHandle) {
                assertEquals(keyHandle, requestedHandle);
                return recovered;
            }

            @Override
            public List<RecoveredCustodiedKey> recoverAllCommitted() {
                return List.of(recovered);
            }
        };
        ContentSigningProviderPort providerPort = (requestedHandle, algorithm, requestedContent) -> {
            providerCalls++;
            return new byte[] {1};
        };

        SignContentUseCase useCase = new SignContentUseCase(metadataPort, providerPort);
        denial = assertThrows(
                expectedDenialType,
                () -> useCase.signContent(
                        keyHandle,
                        ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                        content));
    }

    @When("the client calls signPrehashed with the key's KeyHandle, SHA-256-with-ECDSA, digest algorithm SHA-256, and the digest")
    public void clientCallsPrehashedSigning() {
        digestBeforeSigning = digest.clone();
        PrehashedSigningProviderPort jcaProvider = new JcaPrehashedSigningAdapter(custody);
        PrehashedSigningProviderPort observedProvider = (requestedHandle, algorithm, validatedDigest) -> {
            byte[] exposedCopy = validatedDigest.bytes();
            exposedCopy[0] ^= 1;
            providerDigest = validatedDigest.bytes();
            return jcaProvider.signPrehashed(requestedHandle, algorithm, validatedDigest);
        };
        SignPrehashedUseCase useCase = new SignPrehashedUseCase(custody, observedProvider);
        signature = useCase.signPrehashed(
                keyHandle,
                ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                digestAlgorithm,
                digest);
    }

    @When("the client attempts to call signPrehashed with the key's KeyHandle, SHA-256-with-ECDSA, digest algorithm SHA-256, and the digest")
    public void clientAttemptsPrehashedSigning() {
        PrehashedSigningProviderPort providerPort = (requestedHandle, algorithm, validatedDigest) -> {
            providerCalls++;
            return new byte[] {1};
        };

        SignPrehashedUseCase useCase = new SignPrehashedUseCase(custody, providerPort);
        denial = assertThrows(
                InvalidDigestLengthException.class,
                () -> useCase.signPrehashed(
                        keyHandle,
                        ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                        digestAlgorithm,
                        digest));
    }

    @Then("the KMS returns a typed invalid-digest-length error requiring exactly {int} bytes")
    public void kmsReturnsTypedInvalidDigestLength(int expectedLength) {
        InvalidDigestLengthException invalidLength = assertInstanceOf(InvalidDigestLengthException.class, denial);
        assertEquals(
                "SHA-256 digest must be exactly " + expectedLength + " bytes, but was " + digest.length,
                invalidLength.getMessage());
    }

    @Then("the KMS returns a typed key-usage denial")
    public void kmsReturnsTypedKeyUsageDenial() {
        KeyUsageDeniedException usageDenial = assertInstanceOf(KeyUsageDeniedException.class, denial);
        assertEquals(keyHandle, usageDenial.keyHandle());
        assertEquals(KmsKeyUsage.SIGN, usageDenial.requiredUsage());
    }

    @Then("the KMS returns a typed key-lifecycle denial for state {word}")
    public void kmsReturnsTypedKeyLifecycleDenial(String stateToken) {
        KeyNotUsableException lifecycleDenial = assertInstanceOf(KeyNotUsableException.class, denial);
        KeyLifecycleState assertedState = KeyLifecycleState.findByWireToken(stateToken).orElseThrow();
        assertSame(expectedLifecycleState, assertedState);
        assertEquals(keyHandle, lifecycleDenial.keyHandle());
        assertSame(assertedState, lifecycleDenial.lifecycleState());
    }

    @Then("the KMS signs the supplied digest without hashing it again")
    public void kmsSignsSuppliedDigestWithoutHashingAgain() {
        assertEquals(32, providerDigest.length, "the provider must receive the validated SHA-256 digest length");
        assertTrue(
                MessageDigest.isEqual(digest, providerDigest),
                "the provider must receive exactly the supplied application-validated digest");
    }

    @Then("the caller's digest remains unchanged after signing")
    public void callerDigestRemainsUnchangedAfterSigning() {
        assertTrue(
                MessageDigest.isEqual(digestBeforeSigning, digest),
                "signing must not mutate the caller's digest bytes");
    }

    @Then("the KMS returns a DER-encoded ECDSA-Sig-Value containing r and s")
    public void kmsReturnsDerEncodedEcdsaSignature() {
        ByteBuffer der = ByteBuffer.wrap(signature);
        assertEquals(0x30, Byte.toUnsignedInt(der.get()), "ECDSA-Sig-Value must be a sequence");
        assertEquals(der.remaining() - 1, Byte.toUnsignedInt(der.get()), "sequence length must be exact");
        BigInteger r = readPositiveDerInteger(der, "r");
        BigInteger s = readPositiveDerInteger(der, "s");
        assertTrue(r.signum() > 0, "r must be positive");
        assertTrue(s.signum() > 0, "s must be positive");
        assertFalse(der.hasRemaining(), "ECDSA-Sig-Value must not contain trailing bytes");
    }

    @Then("verification of that signature against the original content and corresponding public key using SHA-256-with-ECDSA is VALID")
    public void signatureVerifiesAgainstOriginalContent() throws Exception {
        PublicKey publicKey = KeyFactory.getInstance("EC")
                .generatePublic(new X509EncodedKeySpec(subjectPublicKeyInfo));
        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(publicKey);
        verifier.update(content);
        assertTrue(verifier.verify(signature), "independent verification must be VALID");

        Signature prehashedContentVerifier = Signature.getInstance("SHA256withECDSA");
        prehashedContentVerifier.initVerify(publicKey);
        prehashedContentVerifier.update(MessageDigest.getInstance("SHA-256").digest(content));
        assertFalse(
                prehashedContentVerifier.verify(signature),
                "the SHA-256 digest must not have been treated as signContent input");
    }

    @Then("verification against the original content and corresponding public key using SHA-256-with-ECDSA is VALID")
    public void prehashedSignatureVerifiesAgainstOriginalContent() throws Exception {
        signatureVerifiesAgainstOriginalContent();
    }

    @Then("the verification result is VALID")
    public void verificationResultIsValid() {
        assertSame(ContentVerificationResult.VALID, verificationResult);
    }

    @Then("the verification result is INVALID")
    public void verificationResultIsInvalid() {
        assertSame(ContentVerificationResult.INVALID, verificationResult);
    }

    @Then("no signing provider operation is attempted")
    public void noSigningProviderOperationIsAttempted() {
        assertEquals(0, providerCalls);
    }

    private static BigInteger readPositiveDerInteger(ByteBuffer der, String component) {
        assertTrue(der.hasRemaining(), component + " tag must be present");
        assertEquals(0x02, Byte.toUnsignedInt(der.get()), component + " must be an INTEGER");
        assertTrue(der.hasRemaining(), component + " length must be present");
        int length = Byte.toUnsignedInt(der.get());
        assertTrue(length > 0 && length <= der.remaining(), component + " length must be valid");
        byte[] value = new byte[length];
        der.get(value);
        return new BigInteger(value);
    }
}
