package io.github.noirspring.core.replay;

import io.github.noirspring.core.InvalidProofException;
import io.github.noirspring.core.NoirProof;
import io.github.noirspring.core.NoirVerifier;
import io.github.noirspring.core.VerificationResult;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Prevents a proof from being accepted twice.
 *
 * <p>Flow:
 * <ol>
 * <li>the server calls {@link #issueChallenge()} and sends the challenge to the client;</li>
 * <li>the client proves with the challenge as the <strong>last</strong> public input of the
 * circuit (for example {@code challenge: pub Field});</li>
 * <li>the server calls {@link #verify(String, byte[], String, String...)} with the same
 * challenge. The challenge is consumed first: a second submission of the same proof, a stolen
 * proof, or a proof made for an expired or unknown challenge is invalid.</li>
 * </ol>
 *
 * <p>The challenge is consumed even when verification then fails, so every attempt needs a new
 * challenge.
 */
public final class ReplayProtection {

    /** Detail of the result returned when the challenge is rejected. */
    public static final String CHALLENGE_REJECTED = "Challenge unknown, expired or already used";

    private final NoirVerifier verifier;
    private final ChallengeStore challenges;

    public ReplayProtection(NoirVerifier verifier, ChallengeStore challenges) {
        this.verifier = Objects.requireNonNull(verifier, "verifier must not be null");
        this.challenges = Objects.requireNonNull(challenges, "challenges must not be null");
    }

    /**
     * Issues a one-time challenge to send to the client.
     *
     * @return the challenge
     */
    public Challenge issueChallenge() {
        return challenges.issue();
    }

    /**
     * Consumes the challenge, then verifies the proof with the challenge appended as the last
     * public input.
     *
     * @param circuitName the name of a registered circuit
     * @param proof the raw proof bytes
     * @param challenge the challenge value sent back by the client
     * @param publicInputs the other public inputs, set by the server, in circuit order
     * @return the verification result; invalid if the challenge was rejected
     */
    public VerificationResult verify(String circuitName, byte[] proof, String challenge, String... publicInputs) {
        Objects.requireNonNull(publicInputs, "publicInputs must not be null");
        return verify(circuitName, proof, challenge, List.of(publicInputs));
    }

    /**
     * Same as {@link #verify(String, byte[], String, String...)}, with the public inputs as a list.
     *
     * @param circuitName the name of a registered circuit
     * @param proof the raw proof bytes
     * @param challenge the challenge value sent back by the client
     * @param publicInputs the other public inputs, set by the server, in circuit order
     * @return the verification result; invalid if the challenge was rejected
     */
    public VerificationResult verify(String circuitName, byte[] proof, String challenge, List<String> publicInputs) {
        Objects.requireNonNull(circuitName, "circuitName must not be null");
        Objects.requireNonNull(publicInputs, "publicInputs must not be null");
        List<String> inputs = new ArrayList<>(publicInputs);
        inputs.add(Objects.requireNonNullElse(challenge, ""));
        // Validates the proof before burning the challenge, so that a malformed request does not
        // consume it.
        NoirProof noirProof = NoirProof.of(proof, inputs);
        if (!challenges.consume(challenge)) {
            return VerificationResult.invalid(circuitName, Duration.ZERO, CHALLENGE_REJECTED);
        }
        return verifier.verify(circuitName, noirProof);
    }

    /**
     * Same as {@link #verify(String, byte[], String, String...)}, but throws if the proof or the
     * challenge is rejected.
     *
     * @param circuitName the name of a registered circuit
     * @param proof the raw proof bytes
     * @param challenge the challenge value sent back by the client
     * @param publicInputs the other public inputs, set by the server, in circuit order
     * @return the successful verification result
     * @throws InvalidProofException if the proof or the challenge is rejected
     */
    public VerificationResult requireValid(String circuitName, byte[] proof, String challenge,
            String... publicInputs) {
        VerificationResult result = verify(circuitName, proof, challenge, publicInputs);
        if (!result.valid()) {
            throw new InvalidProofException(result);
        }
        return result;
    }
}
