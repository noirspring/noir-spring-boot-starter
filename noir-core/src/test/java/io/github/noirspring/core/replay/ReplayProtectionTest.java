package io.github.noirspring.core.replay;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import io.github.noirspring.core.InvalidProofException;
import io.github.noirspring.core.NoirProof;
import io.github.noirspring.core.VerificationResult;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class ReplayProtectionTest {

    private static final byte[] PROOF = { 1, 2, 3 };

    private final List<NoirProof> verified = new ArrayList<>();

    private final InMemoryChallengeStore store = new InMemoryChallengeStore();

    private final ReplayProtection protection = new ReplayProtection((circuit, proof) -> {
        verified.add(proof);
        return VerificationResult.valid(circuit, Duration.ZERO);
    }, store);

    @Test
    void appendsChallengeAsLastPublicInput() {
        Challenge challenge = protection.issueChallenge();

        VerificationResult result = protection.verify("age-over-18", PROOF, challenge.value(), "2026", "18");

        assertThat(result.valid()).isTrue();
        assertThat(verified).singleElement()
                .satisfies(proof -> assertThat(proof.publicInputs()).containsExactly("2026", "18", challenge.value()));
    }

    @Test
    void rejectsReplayWithoutCallingTheVerifier() {
        Challenge challenge = protection.issueChallenge();
        protection.verify("age-over-18", PROOF, challenge.value(), "2026", "18");

        VerificationResult replay = protection.verify("age-over-18", PROOF, challenge.value(), "2026", "18");

        assertThat(replay.valid()).isFalse();
        assertThat(replay.detail()).isEqualTo(ReplayProtection.CHALLENGE_REJECTED);
        assertThat(verified).hasSize(1);
    }

    @Test
    void rejectsUnknownOrMissingChallenge() {
        assertThat(protection.verify("age-over-18", PROOF, "0x1234", "2026", "18").valid()).isFalse();
        assertThat(protection.verify("age-over-18", PROOF, null, "2026", "18").valid()).isFalse();
        assertThat(verified).isEmpty();
    }

    @Test
    void malformedProofDoesNotBurnTheChallenge() {
        Challenge challenge = protection.issueChallenge();

        assertThatIllegalArgumentException()
                .isThrownBy(() -> protection.verify("age-over-18", new byte[0], challenge.value(), "2026", "18"));

        assertThat(protection.verify("age-over-18", PROOF, challenge.value(), "2026", "18").valid()).isTrue();
    }

    @Test
    void requireValidThrowsOnReplay() {
        Challenge challenge = protection.issueChallenge();
        protection.requireValid("age-over-18", PROOF, challenge.value(), "2026", "18");

        assertThatExceptionOfType(InvalidProofException.class)
                .isThrownBy(() -> protection.requireValid("age-over-18", PROOF, challenge.value(), "2026", "18"))
                .satisfies(ex -> assertThat(ex.getResult().detail()).isEqualTo(ReplayProtection.CHALLENGE_REJECTED));
    }
}
