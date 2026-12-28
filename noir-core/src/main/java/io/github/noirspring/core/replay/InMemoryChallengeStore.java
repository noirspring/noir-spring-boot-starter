package io.github.noirspring.core.replay;

import io.github.noirspring.core.VerificationCapacityExceededException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.random.RandomGenerator;

/**
 * {@link ChallengeStore} that keeps outstanding challenges in memory.
 *
 * <p>Challenges are 248-bit random values from a {@link SecureRandom}, which always fit in a
 * BN254 field element. About {@code maxOutstanding} challenges are kept at most (concurrent
 * callers may briefly exceed it by their number), so a client requesting challenges in a loop
 * cannot exhaust memory. Expired challenges are purged when the store fills up, at most once per
 * {@link #PURGE_INTERVAL}: a full store rejects requests without scanning every entry each time.
 *
 * <p>Suitable for a single application instance. With several instances, use a shared
 * {@link ChallengeStore}.
 */
public final class InMemoryChallengeStore implements ChallengeStore {

    /** Default lifetime of a challenge: 5 minutes. */
    public static final Duration DEFAULT_TTL = Duration.ofMinutes(5);

    /** Default maximum number of outstanding challenges. */
    public static final int DEFAULT_MAX_OUTSTANDING = 100_000;

    /** Minimum time between two purges of expired challenges. */
    static final Duration PURGE_INTERVAL = Duration.ofSeconds(1);

    /** Random bytes per challenge: 31 bytes (248 bits) always lie below the BN254 modulus. */
    static final int CHALLENGE_BYTES = 31;

    /** Longest value accepted by {@link #consume(String)}; anything longer cannot be ours. */
    private static final int MAX_VALUE_LENGTH = 2 + 2 * CHALLENGE_BYTES;

    private final Map<String, Instant> outstanding = new ConcurrentHashMap<>();
    private final Duration ttl;
    private final int maxOutstanding;
    private final Clock clock;
    private final RandomGenerator random;
    private final Object purgeLock = new Object();
    private Instant nextPurge = Instant.MIN;

    /**
     * Creates a store with the default lifetime and capacity.
     */
    public InMemoryChallengeStore() {
        this(DEFAULT_TTL, DEFAULT_MAX_OUTSTANDING);
    }

    /**
     * Creates a store.
     *
     * @param ttl how long a challenge stays valid
     * @param maxOutstanding the maximum number of challenges issued but not yet consumed
     */
    public InMemoryChallengeStore(Duration ttl, int maxOutstanding) {
        this(ttl, maxOutstanding, Clock.systemUTC(), new SecureRandom());
    }

    /**
     * Creates a store with a custom clock and random generator, for tests.
     *
     * @param ttl how long a challenge stays valid
     * @param maxOutstanding the maximum number of challenges issued but not yet consumed
     * @param clock the clock expiry is measured with
     * @param random the source of challenge values; use a {@link SecureRandom} in production
     */
    public InMemoryChallengeStore(Duration ttl, int maxOutstanding, Clock clock, RandomGenerator random) {
        this.ttl = Objects.requireNonNull(ttl, "ttl must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.random = Objects.requireNonNull(random, "random must not be null");
        if (ttl.isZero() || ttl.isNegative()) {
            throw new IllegalArgumentException("ttl must be positive");
        }
        if (maxOutstanding <= 0) {
            throw new IllegalArgumentException("maxOutstanding must be positive");
        }
        this.maxOutstanding = maxOutstanding;
    }

    @Override
    public Challenge issue() {
        Instant now = clock.instant();
        if (outstanding.size() >= maxOutstanding && !purgeExpired(now)) {
            throw new VerificationCapacityExceededException(
                    "Too many outstanding challenges (" + maxOutstanding + "); retry later");
        }
        byte[] bytes = new byte[CHALLENGE_BYTES];
        synchronized (random) {
            random.nextBytes(bytes);
        }
        Challenge challenge = new Challenge("0x" + HexFormat.of().formatHex(bytes), now.plus(ttl));
        outstanding.put(challenge.value(), challenge.expiresAt());
        return challenge;
    }

    @Override
    public boolean consume(String value) {
        if (value == null) {
            return false;
        }
        String key = value.trim().toLowerCase(Locale.ROOT);
        if (key.length() > MAX_VALUE_LENGTH) {
            return false;
        }
        Instant expiry = outstanding.remove(key);
        return expiry != null && clock.instant().isBefore(expiry);
    }

    /**
     * Removes expired challenges, unless a purge ran less than {@link #PURGE_INTERVAL} ago.
     *
     * @param now the current instant
     * @return whether the store has room for a new challenge
     */
    private boolean purgeExpired(Instant now) {
        synchronized (purgeLock) {
            if (now.isBefore(nextPurge)) {
                return outstanding.size() < maxOutstanding;
            }
            nextPurge = now.plus(PURGE_INTERVAL);
            outstanding.values().removeIf(expiry -> !now.isBefore(expiry));
            return outstanding.size() < maxOutstanding;
        }
    }

    /**
     * Returns the number of challenges issued and not yet consumed, expired ones included until
     * they are purged.
     *
     * @return the number of outstanding challenges
     */
    public int outstanding() {
        return outstanding.size();
    }
}
