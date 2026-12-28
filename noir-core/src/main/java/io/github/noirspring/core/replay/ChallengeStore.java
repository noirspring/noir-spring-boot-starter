package io.github.noirspring.core.replay;

/**
 * Issues one-time challenges and accepts each of them at most once.
 *
 * <p>{@link InMemoryChallengeStore} keeps challenges in the memory of one application instance.
 * When several instances serve the same clients, implement this interface over a shared store
 * (Redis, database) whose consumption is atomic, so that a challenge cannot be used once per
 * instance.
 *
 * <p>Implementations must be thread-safe.
 */
public interface ChallengeStore {

    /**
     * Issues a new, unpredictable challenge.
     *
     * @return the challenge to send to the client
     * @throws io.github.noirspring.core.VerificationCapacityExceededException if too many
     *     challenges are outstanding
     */
    Challenge issue();

    /**
     * Consumes a challenge. Returns {@code true} only the first time a challenge that this store
     * issued is presented before it expires; every later call with the same value returns
     * {@code false}.
     *
     * @param value the challenge value sent back by the client
     * @return whether the challenge was valid and is now consumed
     */
    boolean consume(String value);
}
