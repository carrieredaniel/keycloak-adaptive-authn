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
package io.github.mabartos.level;

import io.github.mabartos.context.UserContexts;
import io.github.mabartos.context.location.LocationContext;
import io.github.mabartos.evaluator.location.InitLocationRiskEvaluator;
import io.github.mabartos.spi.engine.RiskEngine;
import io.github.mabartos.spi.engine.RiskScoreAlgorithm;
import io.github.mabartos.spi.engine.StoredRiskProvider;
import io.github.mabartos.spi.level.AdvancedRiskLevels;
import io.github.mabartos.spi.level.RiskLevel;
import io.github.mabartos.spi.level.SimpleRiskLevels;
import io.github.mabartos.ui.RiskBasedPoliciesUiTab;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticator;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.utils.StringUtil;

import java.util.List;
import java.util.Optional;

import static io.github.mabartos.evaluator.location.InitLocationRiskEvaluator.CountryClassification.FOREIGN;

/**
 * Condition for checking the evaluated overall risk score.
 * Gets risk levels directly from the RiskScoreAlgorithm being used.
 */
public class RiskLevelCondition implements ConditionalAuthenticator {
    private static final Logger logger = Logger.getLogger(RiskLevelCondition.class);

    private final boolean isAdvanced;

    public RiskLevelCondition(boolean isAdvanced) {
        this.isAdvanced = isAdvanced;
    }

    @Override
    public boolean matchCondition(AuthenticationFlowContext context) {
        final AuthenticatorConfigModel authConfig = context.getAuthenticatorConfig();

        if (authConfig != null) {
            // Check if risk-based authentication is enabled
            var riskEngine = context.getSession().getProvider(RiskEngine.class);
            if (riskEngine != null && !riskEngine.isRiskBasedAuthnEnabled(context.getRealm())) {
                logger.warn("Risk-based authentication is disabled. Skipping risk level condition check.");
                return false;
            }

            if (riskEngine == null) {
                logger.errorf("RiskEngine not available");
                throw new IllegalStateException("RiskEngine not found");
            }

            RiskScoreAlgorithm algorithm = riskEngine.getRiskScoreAlgorithm(context.getRealm());
            if (algorithm == null) {
                logger.errorf("RiskScoreAlgorithm not available");
                throw new IllegalStateException("RiskScoreAlgorithm not found");
            }

            // Get the appropriate risk levels (simple or advanced) from the algorithm
            List<RiskLevel> riskLevels = isAdvanced
                ? algorithm.getAdvancedRiskLevels().getLevels()
                : algorithm.getSimpleRiskLevels().getLevels();

            String description = isAdvanced ? AdvancedRiskLevels.getDescription() : SimpleRiskLevels.getDescription();

            var level = Optional.ofNullable(authConfig.getConfig().get(AbstractRiskLevelConditionFactory.LEVEL_CONFIG))
                    .filter(StringUtil::isNotBlank)
                    .flatMap(f -> riskLevels.stream().filter(g -> g.name().equals(f)).findAny())
                    .orElseThrow(() -> new IllegalStateException("Cannot find specified level: " + authConfig.getConfig().get(AbstractRiskLevelConditionFactory.LEVEL_CONFIG)));

            var overallRisk = algorithm.getOverallRisk();
            boolean matches;
            String evaluatedLevel;
            String rawEvaluatedLevel;

            if (overallRisk == null || !overallRisk.isValid()) {
                var fallbackLevel = getFallbackLevel(context.getRealm(), riskLevels);
                logger.warnf("Risk evaluation failed or returned invalid result. Using fallback risk level: %s", fallbackLevel);
                evaluatedLevel = fallbackLevel;
                rawEvaluatedLevel = fallbackLevel;
            } else {
                evaluatedLevel = riskLevels.stream()
                        .filter(candidate -> candidate.matchesRisk(overallRisk.getScore()))
                        .map(RiskLevel::name)
                        .findFirst()
                        .orElseThrow(() -> new IllegalStateException(
                                "Overall risk does not match a configured risk level: " + overallRisk.getScore()));
                rawEvaluatedLevel = evaluatedLevel;

                if (!isAdvanced && isForeignCountry(context)) {
                    String shiftedLevel = shiftSimpleLevelForForeignCountry(evaluatedLevel);
                    logger.debugf(
                            "Applying foreign-country simple risk shift: raw=%s, effective=%s",
                            evaluatedLevel,
                            shiftedLevel
                    );
                    evaluatedLevel = shiftedLevel;
                }
            }

            matches = level.name().equals(evaluatedLevel);

            if (matches) {
                logger.debugf("Using %s risk levels from algorithm: %s", description, algorithm.getClass().getSimpleName());
                if (overallRisk != null && overallRisk.isValid()) {
                    if (!rawEvaluatedLevel.equals(evaluatedLevel)) {
                        logger.debugf(
                                "Risk Level Condition (%s) matches foreign-country policy: raw=%s, effective=%s, overallRisk=%f",
                                level.name(),
                                rawEvaluatedLevel,
                                evaluatedLevel,
                                overallRisk.getScore()
                        );
                    } else {
                        logger.debugf("Risk Level Condition (%s) matches the evaluated level: %f < %f <= %f", level.name(), level.lowestRiskValue(), overallRisk.getScore(), level.highestRiskValue());
                    }
                }
                return true;
            } else {
                logger.tracef("Using %s risk levels from algorithm: %s", description, algorithm.getClass().getSimpleName());
                if (overallRisk != null && overallRisk.isValid()) {
                    logger.tracef("Risk Level Condition (%s) DOES NOT MATCH the evaluated level: %f", level.name(), overallRisk.getScore());
                }
                return false;
            }
        }
        return false;
    }

    private boolean isForeignCountry(AuthenticationFlowContext context) {
        try {
            var location = UserContexts.getContext(context.getSession(), LocationContext.class)
                    .getData(context.getRealm())
                    .orElse(null);
            return InitLocationRiskEvaluator.classifyLocation(context.getRealm(), location) == FOREIGN;
        } catch (RuntimeException exception) {
            logger.warn("Could not classify country for simple risk-level shift; retaining calculated level", exception);
            return false;
        }
    }

    static String shiftSimpleLevelForForeignCountry(String level) {
        return switch (level) {
            case SimpleRiskLevels.LOW -> SimpleRiskLevels.MEDIUM;
            case SimpleRiskLevels.MEDIUM, SimpleRiskLevels.HIGH -> SimpleRiskLevels.HIGH;
            default -> throw new IllegalArgumentException("Unknown simple risk level: " + level);
        };
    }

    private String getFallbackLevel(RealmModel realm, List<RiskLevel> riskLevels) {
        String configKey = isAdvanced
                ? RiskBasedPoliciesUiTab.ADVANCED_FALLBACK_LEVEL_CONFIG
                : RiskBasedPoliciesUiTab.SIMPLE_FALLBACK_LEVEL_CONFIG;
        String defaultFallback = SimpleRiskLevels.MEDIUM;

        String fallback = realm.getAttribute(configKey);
        if (StringUtil.isNotBlank(fallback) && riskLevels.stream().anyMatch(l -> l.name().equals(fallback))) {
            return fallback;
        }
        return defaultFallback;
    }

    @Override
    public void action(AuthenticationFlowContext context) {

    }

    @Override
    public boolean requiresUser() {
        return false;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {

    }

    @Override
    public void close() {

    }
}
