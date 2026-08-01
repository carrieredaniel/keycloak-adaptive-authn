package io.github.mabartos.evaluator.turnstile;

import io.github.mabartos.spi.evaluator.RiskEvaluator;
import io.github.mabartos.spi.evaluator.RiskEvaluatorFactory;
import org.keycloak.models.KeycloakSession;

public class TurnstileRiskEvaluatorFactory implements RiskEvaluatorFactory {
    public static final String PROVIDER_ID = "cloudflare-turnstile";
    public static final String NAME = "Cloudflare Turnstile";

    @Override
    public String getName() {
        return NAME;
    }

    @Override
    public String getDescription() {
        return "Validates a Cloudflare Turnstile token and treats failed validation as extreme risk.";
    }

    @Override
    public Class<? extends RiskEvaluator> evaluatorClass() {
        return TurnstileRiskEvaluator.class;
    }

    @Override
    public RiskEvaluator create(KeycloakSession session) {
        return new TurnstileRiskEvaluator(session);
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }
}
