package io.github.mabartos.evaluator.turnstile;

import org.junit.jupiter.api.Test;
import org.keycloak.provider.ProviderConfigProperty;

import java.util.ServiceLoader;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TurnstileFactoryTest {

    @Test
    void authenticatorUsesBackwardCompatibleProviderId() {
        assertEquals("cloudflare-turnstile", new TurnstileAuthenticatorFactory().getId());
    }

    @Test
    void authenticatorDeclaresRequiredConfiguration() {
        var properties = new TurnstileAuthenticatorFactory().getConfigProperties();

        assertTrue(properties.stream().anyMatch(property ->
                TurnstileAuthenticatorFactory.SITE_KEY_CONSOLE.equals(property.getName())));
        assertTrue(properties.stream().anyMatch(property ->
                TurnstileAuthenticatorFactory.SECRET_KEY_CONSOLE.equals(property.getName())
                        && ProviderConfigProperty.STRING_TYPE.equals(property.getType())));
        assertTrue(properties.stream().anyMatch(property ->
                TurnstileAuthenticatorFactory.EXPECTED_ACTION_CONSOLE.equals(property.getName())
                        && "LOGIN".equals(property.getDefaultValue())));
    }

    @Test
    void riskEvaluatorFactoryIsRegistered() {
        boolean registered = ServiceLoader.load(io.github.mabartos.spi.evaluator.RiskEvaluatorFactory.class)
                .stream()
                .map(ServiceLoader.Provider::type)
                .anyMatch(TurnstileRiskEvaluatorFactory.class::equals);

        assertTrue(registered);
    }

    @Test
    void authenticatorFactoryIsRegistered() {
        boolean registered = ServiceLoader.load(org.keycloak.authentication.AuthenticatorFactory.class)
                .stream()
                .map(ServiceLoader.Provider::type)
                .anyMatch(TurnstileAuthenticatorFactory.class::equals);

        assertTrue(registered);
    }
}
