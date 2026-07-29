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
import io.github.mabartos.spi.level.Risk;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import org.jboss.logging.Logger;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import java.util.Locale;
import java.util.Set;

import static io.github.mabartos.spi.evaluator.RiskEvaluator.EvaluationPhase.BEFORE_AUTHN;
import static io.github.mabartos.spi.level.Risk.Score.MEDIUM;
import static io.github.mabartos.spi.level.Risk.Score.NONE;

/**
 * Initializes GeoIP location information and evaluates the country.
 *
 * Policy:
 * - Netherlands: NONE
 * - Other country: MEDIUM
 * - Unknown location or country: MEDIUM
 */
@EvaluationPhase(BEFORE_AUTHN)
public class InitLocationRiskEvaluator extends AbstractRiskEvaluator {
    private static final Logger logger =
            Logger.getLogger(InitLocationRiskEvaluator.class);

    /*
     * Different GeoIP providers can return either a country code or a full
     * country name. Supporting all three values prevents provider-specific
     * behaviour.
     */
    private static final Set<String> TRUSTED_COUNTRIES = Set.of(
            "NL",
            "NETHERLANDS",
            "NEDERLAND"
    );

    private final LocationContext locationContext;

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

            return Risk.of(
                    MEDIUM,
                    "Location data not available"
            );
        }

        String country = normalizeCountry(location.getCountry());

        logger.debugf(
                "GeoIP result: country=%s, city=%s",
                country,
                location.getCity()
        );

        if (country == null) {
            return Risk.of(
                    MEDIUM,
                    "Country could not be determined from IP address"
            );
        }

        if (TRUSTED_COUNTRIES.contains(country)) {
            return Risk.of(
                    NONE,
                    "Connection originates from the Netherlands"
            );
        }

        return Risk.of(
                MEDIUM,
                "Connection originates outside the Netherlands: " + country
        );
    }

    private String normalizeCountry(String country) {
        if (country == null || country.isBlank()) {
            return null;
        }

        return country.trim().toUpperCase(Locale.ROOT);
    }
}