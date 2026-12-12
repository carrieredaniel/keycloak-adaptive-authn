package io.github.mabartos.evaluator.login;

import io.github.mabartos.spi.level.Risk;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import org.keycloak.events.Event;
import org.keycloak.events.EventType;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import static io.github.mabartos.spi.level.Risk.Score.*;
import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;

class LoginFailuresRiskEvaluatorTest {

    private static final long NOW = 1800000000000L;

    private static final String CURRENT_IP =
            "2001:db8:3413:d312::100";

    private static final String SAME_PREFIX =
            "2001:db8:3413:d312::200";

    private static final String OTHER_PREFIX =
            "2001:db8:3413:d313::100";

    @ParameterizedTest
    @CsvSource({
            "0, NONE",
            "1, NONE",
            "3, NONE",
            "4, SMALL",
            "7, SMALL",
            "8, MEDIUM",
            "14, MEDIUM",
            "15, HIGH",
            "24, HIGH",
            "25, VERY_HIGH",
            "90, VERY_HIGH"
    })
    void evaluatesFailureCount(
            int count,
            Risk.Score expected
    ) {
        Risk risk =
                LoginFailuresRiskEvaluator
                        .getRiskLoginFailures(count);

        assertThat(risk.getScore(), is(expected));
    }

    @ParameterizedTest
    @CsvSource({
            "0, MEDIUM",
            "30, MEDIUM",
            "60, MEDIUM",
            "299, MEDIUM",
            "300, SMALL",
            "600, SMALL",
            "899, SMALL",
            "900, NONE",
            "901, NONE",
            "3600, NONE",
            "691200, NONE"
    })
    void evaluatesFailureAge(
            long seconds,
            Risk.Score expected
    ) {
        long failureTime =
                NOW - Duration.ofSeconds(seconds).toMillis();

        Risk risk =
                LoginFailuresRiskEvaluator
                        .getRiskLastFailureTime(failureTime, NOW);

        assertThat(risk.getScore(), is(expected));
    }

    @Test
    void noFailuresReturnsNegativeLow() {
        assertThat(
                evaluate(List.of()).getScore(),
                is(NEGATIVE_LOW)
        );
    }

    @Test
    void missingHistoryReturnsInvalid() {
        assertThat(
                evaluate(null).getScore(),
                is(INVALID)
        );
    }

    @Test
    void historicalFailureFromDifferentNetworkReturnsNone() {
        assertThat(
                evaluate(List.of(
                        failure(691200, OTHER_PREFIX)
                )).getScore(),
                is(NONE)
        );
    }

    @Test
    void failureExactly15MinutesOldReturnsNone() {
        assertThat(
                evaluate(List.of(
                        failure(900, OTHER_PREFIX)
                )).getScore(),
                is(NONE)
        );
    }

    @Test
    void recentFailureFromSameIpReturnsSmall() {
        assertThat(
                evaluate(List.of(
                        failure(600, CURRENT_IP)
                )).getScore(),
                is(SMALL)
        );
    }

    @Test
    void recentFailureFromSameIpv6PrefixReturnsSmall() {
        assertThat(
                evaluate(List.of(
                        failure(600, SAME_PREFIX)
                )).getScore(),
                is(SMALL)
        );
    }

    @Test
    void recentFailureFromDifferentNetworkReturnsMedium() {
        assertThat(
                evaluate(List.of(
                        failure(600, OTHER_PREFIX)
                )).getScore(),
                is(MEDIUM)
        );
    }

    @Test
    void veryRecentFailureFromSamePrefixReturnsMedium() {
        assertThat(
                evaluate(List.of(
                        failure(120, SAME_PREFIX)
                )).getScore(),
                is(MEDIUM)
        );
    }

    @Test
    void invalidHistoricalIpDoesNotRemoveTimeRisk() {
        assertThat(
                evaluate(List.of(
                        failure(600, "localhost")
                )).getScore(),
                is(SMALL)
        );
    }

    @Test
    void futureFailureDoesNotCreateRisk() {
        assertThat(
                evaluate(List.of(
                        failure(-60, OTHER_PREFIX)
                )).getScore(),
                is(INVALID)
        );
    }

    @Test
    void futureFailureDoesNotHideRecentFailure() {
        assertThat(
                evaluate(List.of(
                        failure(-60, OTHER_PREFIX),
                        failure(120, SAME_PREFIX)
                )).getScore(),
                is(MEDIUM)
        );
    }

    @Test
    void unorderedHistoryUsesLatestFailure() {
        assertThat(
                evaluate(List.of(
                        failure(3600, OTHER_PREFIX),
                        failure(120, SAME_PREFIX)
                )).getScore(),
                is(MEDIUM)
        );
    }

    @ParameterizedTest
    @CsvSource({
            "8, MEDIUM",
            "15, HIGH",
            "25, VERY_HIGH"
    })
    void detectsRepeatedRecentFailures(
            int count,
            Risk.Score expected
    ) {
        List<Event> failures = new ArrayList<>();

        for (int i = 0; i < count; i++) {
            failures.add(failure(i + 1, SAME_PREFIX));
        }

        assertThat(
                evaluate(failures).getScore(),
                is(expected)
        );
    }

    @Test
    void failuresExactly60SecondsOldAreOutsideCountWindow() {
        List<Event> failures = new ArrayList<>();

        for (int i = 0; i < 25; i++) {
            failures.add(failure(60, CURRENT_IP));
        }

        assertThat(
                evaluate(failures).getScore(),
                is(MEDIUM)
        );
    }

    @Test
    void sameIpv6PrefixAddsNoMismatchRisk() {
        assertThat(
                LoginFailuresRiskEvaluator.getRiskLastIP(
                        CURRENT_IP,
                        SAME_PREFIX
                ).getScore(),
                is(NONE)
        );
    }

    @Test
    void differentIpv6PrefixAddsMismatchRisk() {
        assertThat(
                LoginFailuresRiskEvaluator.getRiskLastIP(
                        CURRENT_IP,
                        OTHER_PREFIX
                ).getScore(),
                is(MEDIUM)
        );
    }

    @Test
    void differentIpv4AddressAddsMismatchRisk() {
        assertThat(
                LoginFailuresRiskEvaluator.getRiskLastIP(
                        "192.0.2.10",
                        "192.0.2.11"
                ).getScore(),
                is(MEDIUM)
        );
    }

    @Test
    void mappedIpv4AddressAddsNoMismatchRisk() {
        assertThat(
                LoginFailuresRiskEvaluator.getRiskLastIP(
                        "::ffff:192.0.2.10",
                        "192.0.2.10"
                ).getScore(),
                is(NONE)
        );
    }

    @Test
    void invalidIpReturnsInvalid() {
        assertThat(
                LoginFailuresRiskEvaluator.getRiskLastIP(
                        CURRENT_IP,
                        null
                ).getScore(),
                is(INVALID)
        );
    }

    @ParameterizedTest
    @CsvSource({
            "VERY_HIGH, true, HIGH",
            "HIGH, true, MEDIUM",
            "MEDIUM, true, MEDIUM",
            "SMALL, true, SMALL",
            "NONE, true, NONE",
            "HIGH, false, HIGH",
            "VERY_HIGH, false, VERY_HIGH"
    })
    void appliesLimitedKnownIpMitigation(
            Risk.Score original,
            boolean knownIp,
            Risk.Score expected
    ) {
        Risk risk =
                LoginFailuresRiskEvaluator
                        .applyKnownIpMitigation(
                                Risk.of(original),
                                knownIp
                        );

        assertThat(risk.getScore(), is(expected));
    }

    private static Risk evaluate(List<Event> events) {
        return LoginFailuresRiskEvaluator
                .evaluateFailureHistory(
                        events,
                        CURRENT_IP,
                        NOW
                );
    }

    private static Event failure(long ageSeconds, String ip) {
        Event event = new Event();

        event.setType(EventType.LOGIN_ERROR);
        event.setTime(
                NOW - Duration.ofSeconds(ageSeconds).toMillis()
        );
        event.setIpAddress(ip);

        return event;
    }
}
