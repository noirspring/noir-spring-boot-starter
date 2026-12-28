package io.github.noirspring.core.replay;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import io.github.noirspring.core.VerificationCapacityExceededException;
import io.github.noirspring.core.bb.PublicInputsEncoder;
import java.math.BigInteger;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.HashSet;
import java.util.Random;
import java.util.Set;
import org.junit.jupiter.api.Test;

class InMemoryChallengeStoreTest {

    private final MutableClock clock = new MutableClock(Instant.parse("2026-06-01T00:00:00Z"));

    private final InMemoryChallengeStore store =
            new InMemoryChallengeStore(Duration.ofMinutes(5), 3, clock, new Random(42));

    @Test
    void issuesUnpredictableFieldElements() {
        InMemoryChallengeStore secure = new InMemoryChallengeStore();
        Set<String> values = new HashSet<>();
        for (int i = 0; i < 1000; i++) {
            Challenge challenge = secure.issue();
            assertThat(challenge.value()).matches("0x[0-9a-f]{62}");
            assertThat(new BigInteger(challenge.value().substring(2), 16))
                    .isLessThan(PublicInputsEncoder.BN254_SCALAR_FIELD_MODULUS);
            values.add(challenge.value());
        }
        assertThat(values).hasSize(1000);
    }

    @Test
    void acceptsEachChallengeOnlyOnce() {
        Challenge challenge = store.issue();

        assertThat(store.consume(challenge.value())).isTrue();
        assertThat(store.consume(challenge.value())).isFalse();
    }

    @Test
    void ignoresCaseAndSurroundingSpaces() {
        Challenge challenge = store.issue();

        assertThat(store.consume("  " + challenge.value().toUpperCase() + " ")).isTrue();
    }

    @Test
    void rejectsExpiredChallenge() {
        Challenge challenge = store.issue();
        assertThat(challenge.expiresAt()).isEqualTo(clock.instant().plus(Duration.ofMinutes(5)));

        clock.advance(Duration.ofMinutes(5));

        assertThat(store.consume(challenge.value())).isFalse();
    }

    @Test
    void rejectsUnknownMalformedAndNullChallenges() {
        store.issue();

        assertThat(store.consume("0x" + "ab".repeat(31))).isFalse();
        assertThat(store.consume("not a challenge")).isFalse();
        assertThat(store.consume("0x" + "a".repeat(10_000))).isFalse();
        assertThat(store.consume(null)).isFalse();
    }

    @Test
    void boundsOutstandingChallengesAndPurgesExpiredOnes() {
        store.issue();
        store.issue();
        store.issue();

        assertThatExceptionOfType(VerificationCapacityExceededException.class).isThrownBy(store::issue);

        clock.advance(Duration.ofMinutes(6));
        assertThat(store.issue()).isNotNull();
        assertThat(store.outstanding()).isEqualTo(1);
    }

    @Test
    void fullStorePurgesAtMostOncePerInterval() {
        store.issue(); // expires at 00:05:00
        clock.advance(Duration.ofMinutes(4));
        store.issue();
        store.issue();

        clock.advance(Duration.ofSeconds(59).plusMillis(500)); // 00:04:59.5: purge, nothing expired
        assertThatExceptionOfType(VerificationCapacityExceededException.class).isThrownBy(store::issue);

        clock.advance(Duration.ofMillis(500)); // 00:05:00: first challenge expired, purge throttled
        assertThatExceptionOfType(VerificationCapacityExceededException.class).isThrownBy(store::issue);
        assertThat(store.outstanding()).isEqualTo(3);

        clock.advance(Duration.ofMillis(500)); // 00:05:00.5: next purge allowed
        assertThat(store.issue()).isNotNull();
        assertThat(store.outstanding()).isEqualTo(3);
    }

    @Test
    void rejectsInvalidSettings() {
        assertThatIllegalArgumentException().isThrownBy(() -> new InMemoryChallengeStore(Duration.ZERO, 1));
        assertThatIllegalArgumentException().isThrownBy(() -> new InMemoryChallengeStore(Duration.ofMinutes(1), 0));
    }

    static final class MutableClock extends Clock {

        private Instant now;

        MutableClock(Instant now) {
            this.now = now;
        }

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }
    }
}
