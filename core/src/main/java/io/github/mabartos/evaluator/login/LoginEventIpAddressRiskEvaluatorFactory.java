package io.github.mabartos.evaluator.login;

import io.github.mabartos.spi.evaluator.RiskEvaluator;
import io.github.mabartos.spi.evaluator.RiskEvaluatorFactory;
import org.keycloak.models.KeycloakSession;

public class LoginEventIpAddressRiskEvaluatorFactory implements RiskEvaluatorFactory {
    public static final String PROVIDER_ID = "login-event-ip-address-risk-evaluator";
    public static final String NAME = "Known IP address";

    @Override
    public RiskEvaluator create(KeycloakSession session) {
        return new LoginEventIpAddressRiskEvaluator(session);
    }

    @Override
    public String getName() {
        return NAME;
    }

    @Override
    public String getDescription() {
        return "Evaluates successful login IP history using "
                + "exact IPv4 and IPv6 address matching, "
                + "including IPv6 /64 network recognition. "
                + "Familiar networks are weaker trust signals "
                + "than familiar exact IP addresses.";
    }

    @Override
    public Class<? extends RiskEvaluator> evaluatorClass() {
        return LoginEventIpAddressRiskEvaluator.class;
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }
}
