/*
 * Copyright 2024 Red Hat, Inc. and/or its affiliates
 * and other contributors as indicated by the @author tags.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.github.mabartos.evaluator.location;

import io.github.mabartos.context.UserContexts;
import io.github.mabartos.context.location.LocationContext;
import io.github.mabartos.context.location.LocationData;
import io.github.mabartos.spi.evaluator.AbstractRiskEvaluator;
import io.github.mabartos.spi.evaluator.EvaluationPhase;
import io.github.mabartos.spi.evaluator.RiskEvaluatorFactory;
import io.github.mabartos.spi.level.Risk;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import org.jboss.logging.Logger;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.utils.StringUtil;

import java.util.Arrays;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

import static io.github.mabartos.spi.evaluator.RiskEvaluator.EvaluationPhase.BEFORE_AUTHN;
import static io.github.mabartos.spi.level.Risk.Score.MEDIUM;
import static io.github.mabartos.spi.level.Risk.Score.SMALL;

/**
 * Initializes GeoIP location information and evaluates the country.
 *
 * Policy:
 * - Any known country: SMALL baseline evidence
 * - A country outside the configured LOW-risk list is shifted one simple risk
 *   level by the simple risk-level condition
 * - Unknown location or country: MEDIUM
 */
@EvaluationPhase(BEFORE_AUTHN)
public class InitLocationRiskEvaluator extends AbstractRiskEvaluator {
    private static final Logger logger =
            Logger.getLogger(InitLocationRiskEvaluator.class);

    public static final String LOW_RISK_COUNTRIES_SETTING_KEY = "low-risk-countries";
    public static final String LOW_RISK_COUNTRIES_CONFIG =
            RiskEvaluatorFactory.getAdditionalSettingConfig(
                    InitLocationRiskEvaluator.class,
                    LOW_RISK_COUNTRIES_SETTING_KEY
            );
    public static final String DEFAULT_LOW_RISK_COUNTRIES =
            "NL, Netherlands, The Netherlands, Nederland";
    private static final Set<String> DEFAULT_LOW_RISK_COUNTRY_VALUES =
            parseLowRiskCountries(DEFAULT_LOW_RISK_COUNTRIES);

    private final LocationContext locationContext;

    public enum CountryClassification {
        CONFIGURED_LOW_RISK,
        FOREIGN,
        UNKNOWN
    }

    public InitLocationRiskEvaluator(KeycloakSession session) {
        this.locationContext =
                UserContexts.getContext(session, LocationContext.class);
    }

    @Override
    public Risk evaluate(
            @Nonnull RealmModel realm,
            @Nullable UserModel knownUser
    ) {
        LocationData location;

        try {
            location = locationContext.getData(realm).orElse(null);
        } catch (RuntimeException exception) {
            logger.warn(
                    "GeoIP location lookup failed; returning MEDIUM risk",
                    exception
            );

            return Risk.of(
                    MEDIUM,
                    "GeoIP lookup failed"
            );
        }

        if (location == null) {
            logger.debug(
                    "GeoIP returned no location data; returning MEDIUM risk"
            );

            return calculateLocationRisk(null);
        }

        String country = normalizeCountry(location.getCountry());

        logger.debugf(
                "GeoIP result: country=%s, city=%s",
                country,
                location.getCity()
        );

        return calculateCountryRisk(country, getLowRiskCountries(realm));
    }

    static Risk calculateLocationRisk(@Nullable LocationData location) {
        return calculateLocationRisk(location, DEFAULT_LOW_RISK_COUNTRY_VALUES);
    }

    static Risk calculateLocationRisk(
            @Nullable LocationData location,
            Set<String> lowRiskCountries
    ) {
        if (location == null) {
            return Risk.of(
                    MEDIUM,
                    "Location data not available"
            );
        }

        return calculateCountryRisk(
                normalizeCountry(location.getCountry()),
                lowRiskCountries
        );
    }

    static Set<String> parseLowRiskCountries(@Nullable String configuredCountries) {
        if (StringUtil.isBlank(configuredCountries)) {
            return DEFAULT_LOW_RISK_COUNTRY_VALUES;
        }

        return Arrays.stream(configuredCountries.split(","))
                .map(InitLocationRiskEvaluator::normalizeCountry)
                .filter(StringUtil::isNotBlank)
                .collect(Collectors.toUnmodifiableSet());
    }

    private static Set<String> getLowRiskCountries(RealmModel realm) {
        return parseLowRiskCountries(realm.getAttribute(LOW_RISK_COUNTRIES_CONFIG));
    }

    private static Risk calculateCountryRisk(
            @Nullable String country,
            Set<String> lowRiskCountries
    ) {
        return switch (classifyCountry(country, lowRiskCountries)) {
            case UNKNOWN -> Risk.of(
                    MEDIUM,
                    "Country could not be determined from IP address"
            );
            case CONFIGURED_LOW_RISK -> Risk.of(
                    SMALL,
                    "Connection originates from a configured LOW-risk country: " + country
            );
            case FOREIGN -> Risk.of(
                    SMALL,
                    "Foreign country uses neutral country evidence; simple risk level will be shifted: " + country
            );
        };
    }

    public static CountryClassification classifyLocation(
            RealmModel realm,
            @Nullable LocationData location
    ) {
        String country = location == null ? null : normalizeCountry(location.getCountry());
        return classifyCountry(country, getLowRiskCountries(realm));
    }

    static CountryClassification classifyCountry(
            @Nullable String country,
            Set<String> lowRiskCountries
    ) {
        if (country == null) {
            return CountryClassification.UNKNOWN;
        }
        return lowRiskCountries.contains(country)
                ? CountryClassification.CONFIGURED_LOW_RISK
                : CountryClassification.FOREIGN;
    }

    private static String normalizeCountry(String country) {
        if (country == null || country.isBlank()) {
            return null;
        }

        return country.trim().toUpperCase(Locale.ROOT);
    }
}
