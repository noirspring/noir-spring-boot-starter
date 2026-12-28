package io.github.noirspring.autoconfigure;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

import io.github.noirspring.core.NoirProof;
import io.github.noirspring.core.NoirVerifier;
import io.github.noirspring.core.ProofLimits;
import io.github.noirspring.core.VerificationCapacityExceededException;
import io.github.noirspring.core.VerificationResult;
import io.github.noirspring.core.bb.BbCliOptions;
import io.github.noirspring.core.bb.BbCliVerifier;
import io.github.noirspring.core.circuit.CircuitRegistry;
import io.github.noirspring.core.replay.Challenge;
import io.github.noirspring.core.replay.ChallengeStore;
import io.github.noirspring.core.replay.InMemoryChallengeStore;
import io.github.noirspring.core.replay.ReplayProtection;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.diagnostics.FailureAnalysis;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

class NoirAutoConfigurationTest {

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(NoirAutoConfiguration.class));

    @Test
    void registersBbVerifierByDefault() {
        contextRunner.run(context -> {
            assertThat(context).hasSingleBean(NoirVerifier.class);
            assertThat(context.getBean(NoirVerifier.class)).isInstanceOf(BbCliVerifier.class);
            assertThat(context.getBean(CircuitRegistry.class).names()).isEmpty();
        });
    }

    @Test
    void loadsConfiguredCircuits() {
        contextRunner
                .withPropertyValues("noir.circuits.test-circuit.verification-key=classpath:circuits/test-circuit/vk")
                .run(context -> {
                    CircuitRegistry registry = context.getBean(CircuitRegistry.class);
                    assertThat(registry.require("test-circuit").verificationKey())
                            .isEqualTo("test-verification-key".getBytes(StandardCharsets.UTF_8));
                });
    }

    @Test
    void bindsBbOptions() {
        contextRunner
                .withPropertyValues("noir.bb.executable=/opt/bb/bin/bb", "noir.bb.scheme=ultra_keccak_honk",
                        "noir.bb.timeout=5s", "noir.bb.extra-arguments=--verbose")
                .run(context -> {
                    BbCliVerifier verifier = context.getBean(BbCliVerifier.class);
                    assertThat(verifier.options().executable()).isEqualTo("/opt/bb/bin/bb");
                    assertThat(verifier.options().scheme()).isEqualTo("ultra_keccak_honk");
                    assertThat(verifier.options().timeout()).isEqualTo(Duration.ofSeconds(5));
                    assertThat(verifier.options().extraArguments()).containsExactly("--verbose");
                });
    }

    @Test
    void bindsProofLimits() {
        contextRunner
                .withPropertyValues("noir.limits.max-proof-size=64KB", "noir.limits.max-public-inputs=4")
                .run(context -> {
                    BbCliVerifier verifier = context.getBean(BbCliVerifier.class);
                    assertThat(verifier.limits()).isEqualTo(new ProofLimits(64 * 1024, 4));
                });
    }

    @Test
    void usesDefaultProofLimits() {
        contextRunner.run(context -> assertThat(context.getBean(BbCliVerifier.class).limits())
                .isEqualTo(ProofLimits.defaults()));
    }

    @Test
    void bindsConcurrencyAndCrsOptions(@TempDir Path crs) {
        contextRunner
                .withPropertyValues("noir.bb.crs-path=" + crs, "noir.bb.max-concurrent-verifications=3",
                        "noir.bb.queue-timeout=2s")
                .run(context -> {
                    BbCliOptions options = context.getBean(BbCliVerifier.class).options();
                    assertThat(options.crsPath()).isEqualTo(crs);
                    assertThat(options.maxConcurrentVerifications()).isEqualTo(3);
                    assertThat(options.queueTimeout()).isEqualTo(Duration.ofSeconds(2));
                });
    }

    @Test
    void registersReplayProtectionByDefault() {
        contextRunner.run(context -> {
            assertThat(context).hasSingleBean(ReplayProtection.class);
            assertThat(context.getBean(ChallengeStore.class)).isInstanceOf(InMemoryChallengeStore.class);
            Challenge challenge = context.getBean(ReplayProtection.class).issueChallenge();
            assertThat(challenge.expiresAt()).isBetween(Instant.now().plus(InMemoryChallengeStore.DEFAULT_TTL)
                    .minusSeconds(60), Instant.now().plus(InMemoryChallengeStore.DEFAULT_TTL));
        });
    }

    @Test
    void bindsChallengeOptions() {
        contextRunner.withPropertyValues("noir.challenges.ttl=30s", "noir.challenges.max-outstanding=1")
                .run(context -> {
                    ChallengeStore store = context.getBean(ChallengeStore.class);
                    Challenge challenge = store.issue();
                    assertThat(challenge.expiresAt()).isBefore(Instant.now().plusSeconds(31));
                    assertThat(store.consume(challenge.value())).isTrue();
                    store.issue();
                    assertThatExceptionOfType(VerificationCapacityExceededException.class).isThrownBy(store::issue);
                });
    }

    @Test
    void failsWithClearReportOnInvalidChallengeTtl() {
        contextRunner.withPropertyValues("noir.challenges.ttl=0s")
                .run(context -> assertThat(analyze(context.getStartupFailure()).getDescription())
                        .contains("noir.challenges.*").contains("ttl must be positive"));
    }

    @Test
    void backsOffWhenUserDefinesChallengeStore() {
        contextRunner.withBean(ChallengeStore.class, () -> new InMemoryChallengeStore(Duration.ofSeconds(1), 1))
                .run(context -> {
                    assertThat(context).hasSingleBean(ChallengeStore.class);
                    assertThat(context.getBean(ChallengeStore.class).issue().expiresAt())
                            .isBefore(Instant.now().plusSeconds(2));
                });
    }

    @Test
    void challengeDefaultsMatchCoreDefaults() {
        NoirProperties.Challenges challenges = new NoirProperties().getChallenges();

        assertThat(challenges.getTtl()).isEqualTo(InMemoryChallengeStore.DEFAULT_TTL);
        assertThat(challenges.getMaxOutstanding()).isEqualTo(InMemoryChallengeStore.DEFAULT_MAX_OUTSTANDING);
    }

    @Test
    void propertyDefaultsMatchCoreDefaults() {
        NoirProperties properties = new NoirProperties();
        BbCliOptions defaults = BbCliOptions.defaults();

        assertThat(NoirAutoConfiguration.bbOptions(properties.getBb())).isEqualTo(defaults);
        assertThat(NoirAutoConfiguration.proofLimits(properties.getLimits())).isEqualTo(ProofLimits.defaults());
    }

    @Test
    void failsWithClearReportWhenCrsPathDoesNotExist(@TempDir Path dir) {
        Path missing = dir.resolve("missing");
        contextRunner.withPropertyValues("noir.bb.crs-path=" + missing)
                .run(context -> assertThat(analyze(context.getStartupFailure())).satisfies(analysis -> {
                    assertThat(analysis.getDescription()).contains("noir.bb.crs-path").contains(missing.toString());
                    assertThat(analysis.getAction()).contains("~/.bb-crs");
                }));
    }

    @Test
    void failsWithClearReportOnInvalidTimeout() {
        contextRunner.withPropertyValues("noir.bb.timeout=0s")
                .run(context -> assertThat(analyze(context.getStartupFailure()).getDescription())
                        .contains("noir.bb.*").contains("timeout must be positive"));
    }

    @Test
    void failsWithClearReportWhenVerificationKeyFileIsMissing() {
        contextRunner.withPropertyValues("noir.circuits.ghost.verification-key=classpath:circuits/ghost/vk")
                .run(context -> assertThat(analyze(context.getStartupFailure())).satisfies(analysis -> {
                    assertThat(analysis.getDescription()).contains("noir.circuits.ghost.verification-key");
                    assertThat(analysis.getAction()).contains("bb write_vk");
                }));
    }

    @Test
    void registersStartupReporterByDefault() {
        contextRunner.run(context -> assertThat(context).hasSingleBean(NoirStartupReporter.class));
    }

    @Test
    void startupReporterCanBeDisabled() {
        contextRunner.withPropertyValues("noir.bb.check-on-startup=false")
                .run(context -> assertThat(context).doesNotHaveBean(NoirStartupReporter.class));
    }

    @Test
    void failsFastWhenVerificationKeyIsMissing() {
        contextRunner
                .withPropertyValues("noir.circuits.ghost.verification-key=classpath:circuits/ghost/vk")
                .run(context -> assertThat(context).hasFailed()
                        .getFailure()
                        .rootCause()
                        .hasMessageContaining("Verification key of Noir circuit 'ghost' not found"));
    }

    @Test
    void backsOffWhenDisabled() {
        contextRunner.withPropertyValues("noir.enabled=false")
                .run(context -> assertThat(context).doesNotHaveBean(NoirVerifier.class));
    }

    @Test
    void backsOffWhenUserDefinesVerifier() {
        contextRunner.withUserConfiguration(CustomVerifierConfiguration.class).run(context -> {
            assertThat(context).hasSingleBean(NoirVerifier.class);
            assertThat(context.getBean(NoirVerifier.class)).isSameAs(CustomVerifierConfiguration.VERIFIER);
            assertThat(context).doesNotHaveBean(NoirStartupReporter.class);
            assertThat(context).hasSingleBean(ReplayProtection.class);
        });
    }

    private static FailureAnalysis analyze(Throwable failure) {
        Throwable cause = failure;
        while (cause != null && !(cause instanceof NoirConfigurationException)) {
            cause = cause.getCause();
        }
        assertThat(cause).as("NoirConfigurationException in the cause chain of %s", failure).isNotNull();
        FailureAnalysis analysis = new NoirConfigurationFailureAnalyzer().analyze(failure);
        assertThat(analysis).isNotNull();
        return analysis;
    }

    @Configuration(proxyBeanMethods = false)
    static class CustomVerifierConfiguration {

        static final NoirVerifier VERIFIER = (String circuit, NoirProof proof) ->
                VerificationResult.valid(circuit, Duration.ZERO);

        @Bean
        NoirVerifier customVerifier() {
            return VERIFIER;
        }
    }
}
