package io.github.noirspring.core.replay;

import java.time.Instant;
import java.util.Objects;

/**
 * A one-time challenge issued by the server. The client proves with it as the last public input
 * of the circuit; the server accepts it once, before {@link #expiresAt()}.
 *
 * @param value the challenge, a {@code 0x}-prefixed hexadecimal BN254 field element
 * @param expiresAt when the challenge stops being accepted
 */
public record Challenge(String value, Instant expiresAt) {

    public Challenge {
        Objects.requireNonNull(value, "value must not be null");
        Objects.requireNonNull(expiresAt, "expiresAt must not be null");
    }
}
