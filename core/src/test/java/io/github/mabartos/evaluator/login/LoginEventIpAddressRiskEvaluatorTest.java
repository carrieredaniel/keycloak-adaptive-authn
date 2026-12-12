package io.github.mabartos.evaluator.login;

import io.github.mabartos.spi.level.Risk;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static io.github.mabartos.spi.level.Risk.Score.*;
import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;

class LoginEventIpAddressRiskEvaluatorTest {

    private static final String CURRENT_IP =
            "2001:db8:3413:d312::100";

    private static final String OTHER_PREFIX =
            "2001:db8:3413:d313::100";

    @ParameterizedTest
    @CsvSource({
            "60, 25, 0, NEGATIVE_LOW",
            "60, 20, 0, NEGATIVE_LOW",
            "60, 19, 0, VERY_SMALL",
            "60, 5, 0, VERY_SMALL",
            "60, 0, 25, VERY_SMALL",
            "60, 0, 20, VERY_SMALL",
            "60, 0, 19, SMALL",
            "60, 0, 5, SMALL",
            "60, 0, 2, SMALL",
            "60, 0, 1, HIGH",
            "60, 0, 0, HIGH",
            "60, 1, 25, VERY_SMALL",
            "3, 1, 0, INVALID",
            "3, 0, 2, HIGH",
            "4, 1, 0, VERY_SMALL",
            "4, 2, 0, NEGATIVE_LOW",
            "4, 0, 2, VERY_SMALL",
            "5, 1, 0, VERY_SMALL",
            "5, 2, 0, NEGATIVE_LOW",
            "0, 0, 0, INVALID"
    })
    void evaluatesLoginHistory(
            int historySize,
            int exactMatches,
            int prefixMatches,
            Risk.Score expected
    ) {
        List<String> history = new ArrayList<>();

        for (int i = 0; i < exactMatches; i++) {
            history.add(CURRENT_IP);
        }

        for (int i = 0; i < prefixMatches; i++) {
            history.add(
                    "2001:db8:3413:d312::"
                            + Integer.toHexString(i + 1)
            );
        }

        while (history.size() < historySize) {
            history.add(OTHER_PREFIX);
        }

        Risk risk =
                LoginEventIpAddressRiskEvaluator
                        .evaluateIpHistory(CURRENT_IP, history);

        assertThat(risk.getScore(), is(expected));
    }

    @Test
    void recognizesNormalizedIpv6Address() {
        Risk risk =
                LoginEventIpAddressRiskEvaluator.evaluateIpHistory(
                        "2001:DB8:0:1::1",
                        List.of(
                                "2001:db8:0:1:0:0:0:1",
                                "2001:db8:0:1::1",
                                OTHER_PREFIX,
                                OTHER_PREFIX
                        )
                );

        assertThat(risk.getScore(), is(NEGATIVE_LOW));
    }

    @Test
    void recognizesExactIpv4Address() {
        Risk risk =
                LoginEventIpAddressRiskEvaluator.evaluateIpHistory(
                        "192.0.2.10",
                        List.of(
                                "192.0.2.10",
                                "192.0.2.10",
                                "192.0.2.20",
                                "192.0.2.30"
                        )
                );

        assertThat(risk.getScore(), is(NEGATIVE_LOW));
    }

    @Test
    void doesNotTrustIpv4Subnet() {
        Risk risk =
                LoginEventIpAddressRiskEvaluator.evaluateIpHistory(
                        "192.0.2.10",
                        List.of(
                                "192.0.2.11",
                                "192.0.2.12",
                                "192.0.2.13",
                                "192.0.2.14"
                        )
                );

        assertThat(risk.getScore(), is(HIGH));
    }

    @Test
    void recognizesIpv4MappedIpv6Address() {
        Risk risk =
                LoginEventIpAddressRiskEvaluator.evaluateIpHistory(
                        "::ffff:192.0.2.10",
                        List.of(
                                "192.0.2.10",
                                "192.0.2.10",
                                "192.0.2.20",
                                "192.0.2.30"
                        )
                );

        assertThat(risk.getScore(), is(NEGATIVE_LOW));
    }

    @Test
    void rejectsInvalidCurrentIp() {
        Risk risk =
                LoginEventIpAddressRiskEvaluator.evaluateIpHistory(
                        "localhost",
                        List.of(CURRENT_IP)
                );

        assertThat(risk.getScore(), is(INVALID));
    }

    @Test
    void rejectsMissingCurrentIp() {
        Risk risk =
                LoginEventIpAddressRiskEvaluator.evaluateIpHistory(
                        null,
                        List.of(CURRENT_IP)
                );

        assertThat(risk.getScore(), is(INVALID));
    }

    @Test
    void rejectsMissingHistory() {
        Risk risk =
                LoginEventIpAddressRiskEvaluator.evaluateIpHistory(
                        CURRENT_IP,
                        null
                );

        assertThat(risk.getScore(), is(INVALID));
    }

    @Test
    void rejectsInvalidHistoricalAddresses() {
        Risk risk =
                LoginEventIpAddressRiskEvaluator.evaluateIpHistory(
                        CURRENT_IP,
                        Arrays.asList(
                                null,
                                "",
                                "localhost",
                                "999.999.999.999"
                        )
                );

        assertThat(risk.getScore(), is(INVALID));
    }

    @Test
    void ignoresInvalidHistoricalAddresses() {
        Risk risk =
                LoginEventIpAddressRiskEvaluator.evaluateIpHistory(
                        CURRENT_IP,
                        Arrays.asList(
                                CURRENT_IP,
                                CURRENT_IP,
                                OTHER_PREFIX,
                                OTHER_PREFIX,
                                null,
                                "",
                                "localhost"
                        )
                );

        assertThat(risk.getScore(), is(NEGATIVE_LOW));
    }
}
