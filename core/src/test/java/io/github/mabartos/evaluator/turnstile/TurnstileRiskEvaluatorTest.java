package io.github.mabartos.evaluator.turnstile;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static io.github.mabartos.spi.level.Risk.Score.EXTREME;
import static io.github.mabartos.spi.level.Risk.Score.NONE;
import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;

class TurnstileRiskEvaluatorTest {

    @Test
    void validVerificationReturnsNoRisk() {
        var verification = successfulVerification("auth.example.com", "LOGIN");

        var risk = TurnstileRiskEvaluator.assessVerification(
                verification,
                "auth.example.com",
                "LOGIN"
        );

        assertThat(risk.getScore(), is(NONE));
    }

    @Test
    void failedVerificationReturnsExtremeRisk() {
        var verification = successfulVerification("auth.example.com", "LOGIN");
        verification.success = false;

        var risk = TurnstileRiskEvaluator.assessVerification(
                verification,
                "auth.example.com",
                "LOGIN"
        );

        assertThat(risk.getScore(), is(EXTREME));
    }

    @Test
    void missingVerificationReturnsExtremeRisk() {
        var risk = TurnstileRiskEvaluator.assessVerification(null, null, null);

        assertThat(risk.getScore(), is(EXTREME));
    }

    @ParameterizedTest
    @ValueSource(strings = {"other.example.com", "auth.example.org"})
    void hostnameMismatchReturnsExtremeRisk(String hostname) {
        var verification = successfulVerification(hostname, "LOGIN");

        var risk = TurnstileRiskEvaluator.assessVerification(
                verification,
                "auth.example.com",
                "LOGIN"
        );

        assertThat(risk.getScore(), is(EXTREME));
    }

    @Test
    void hostnameComparisonIsCaseInsensitive() {
        var verification = successfulVerification("AUTH.EXAMPLE.COM", "LOGIN");

        var risk = TurnstileRiskEvaluator.assessVerification(
                verification,
                "auth.example.com",
                "LOGIN"
        );

        assertThat(risk.getScore(), is(NONE));
    }

    @Test
    void actionMismatchReturnsExtremeRisk() {
        var verification = successfulVerification("auth.example.com", "REGISTER");

        var risk = TurnstileRiskEvaluator.assessVerification(
                verification,
                "auth.example.com",
                "LOGIN"
        );

        assertThat(risk.getScore(), is(EXTREME));
    }

    private static TurnstileRiskEvaluator.TurnstileVerificationResponse successfulVerification(
            String hostname,
            String action
    ) {
        var verification = new TurnstileRiskEvaluator.TurnstileVerificationResponse();
        verification.success = true;
        verification.hostname = hostname;
        verification.action = action;
        return verification;
    }
}
