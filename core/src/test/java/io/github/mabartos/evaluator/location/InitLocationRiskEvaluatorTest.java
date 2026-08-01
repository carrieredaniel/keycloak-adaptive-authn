package io.github.mabartos.evaluator.location;

import io.github.mabartos.context.location.SimpleLocationData;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static io.github.mabartos.spi.level.Risk.Score.MEDIUM;
import static io.github.mabartos.spi.level.Risk.Score.SMALL;
import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;

class InitLocationRiskEvaluatorTest {

    @Test
    void unknownLocationReturnsMediumRisk() {
        var risk = InitLocationRiskEvaluator.calculateLocationRisk(null);

        assertThat(risk.getScore(), is(MEDIUM));
    }

    @Test
    void locationWithoutCountryReturnsMediumRisk() {
        var risk = InitLocationRiskEvaluator.calculateLocationRisk(
                new SimpleLocationData(null, null)
        );

        assertThat(risk.getScore(), is(MEDIUM));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "NL",
            "Netherlands",
            "The Netherlands",
            "Nederland",
            " netherlands "
    })
    void defaultLowRiskCountriesReturnLowRisk(String country) {
        var risk = InitLocationRiskEvaluator.calculateLocationRisk(
                new SimpleLocationData(country, "Amsterdam")
        );

        assertThat(risk.getScore(), is(SMALL));
    }

    @ParameterizedTest
    @ValueSource(strings = {"BE", "Belgium", "DE", "Germany"})
    void otherKnownCountriesUseSameBaselineEvidence(String country) {
        var risk = InitLocationRiskEvaluator.calculateLocationRisk(
                new SimpleLocationData(country, null)
        );

        assertThat(risk.getScore(), is(SMALL));
    }

    @Test
    void otherKnownCountryIsClassifiedAsForeign() {
        var classification = InitLocationRiskEvaluator.classifyCountry(
                "BELGIUM",
                InitLocationRiskEvaluator.parseLowRiskCountries(
                        InitLocationRiskEvaluator.DEFAULT_LOW_RISK_COUNTRIES
                )
        );

        assertThat(
                classification,
                is(InitLocationRiskEvaluator.CountryClassification.FOREIGN)
        );
    }

    @Test
    void configuredCountryReturnsLowRisk() {
        var lowRiskCountries = InitLocationRiskEvaluator.parseLowRiskCountries(
                "Belgium, Germany"
        );
        var risk = InitLocationRiskEvaluator.calculateLocationRisk(
                new SimpleLocationData("belgium", "Brussels"),
                lowRiskCountries
        );

        assertThat(risk.getScore(), is(SMALL));
    }

    @Test
    void blankConfigurationUsesDefaultCountries() {
        assertThat(
                InitLocationRiskEvaluator.parseLowRiskCountries("  "),
                is(InitLocationRiskEvaluator.parseLowRiskCountries(
                        InitLocationRiskEvaluator.DEFAULT_LOW_RISK_COUNTRIES
                ))
        );
    }
}
