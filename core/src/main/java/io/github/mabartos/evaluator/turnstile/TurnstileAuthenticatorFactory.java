package io.github.mabartos.evaluator.turnstile;

import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;
import org.keycloak.quarkus.runtime.configuration.Configuration;

import java.util.List;
import java.util.Optional;

public class TurnstileAuthenticatorFactory implements AuthenticatorFactory {
    public static final String PROVIDER_ID = TurnstileRiskEvaluatorFactory.PROVIDER_ID;

    public static final String SITE_KEY_CONSOLE = "site.key";
    public static final String SECRET_KEY_CONSOLE = "secret.key";
    public static final String EXPECTED_HOSTNAME_CONSOLE = "expected.hostname";
    public static final String EXPECTED_ACTION_CONSOLE = "expected.action";

    private static final String SITE_KEY_PROPERTY = "turnstile.site.key";
    private static final String SECRET_KEY_PROPERTY = "turnstile.secret.key";
    private static final String EXPECTED_HOSTNAME_PROPERTY = "turnstile.expected.hostname";
    private static final String EXPECTED_ACTION_PROPERTY = "turnstile.expected.action";

    private static final AuthenticationExecutionModel.Requirement[] REQUIREMENT_CHOICES = {
            AuthenticationExecutionModel.Requirement.REQUIRED,
            AuthenticationExecutionModel.Requirement.DISABLED
    };

    @Override
    public Authenticator create(KeycloakSession session) {
        return new TurnstileRiskEvaluator(session);
    }

    @Override
    public String getDisplayType() {
        return "Cloudflare Turnstile risk evaluator";
    }

    @Override
    public String getReferenceCategory() {
        return "Cloudflare Turnstile risk evaluator";
    }

    @Override
    public String getHelpText() {
        return "Validates a Cloudflare Turnstile token and uses the result as a risk signal.";
    }

    @Override
    public boolean isConfigurable() {
        return true;
    }

    @Override
    public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
        return REQUIREMENT_CHOICES;
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return ProviderConfigurationBuilder.create()
                .property()
                .name(SITE_KEY_CONSOLE)
                .label("Turnstile Site Key")
                .helpText("Public Cloudflare Turnstile site key.")
                .type(ProviderConfigProperty.STRING_TYPE)
                .add()
                .property()
                .name(SECRET_KEY_CONSOLE)
                .label("Turnstile Secret Key")
                .helpText("Secret key used for server-side Siteverify validation.")
                .type(ProviderConfigProperty.STRING_TYPE)
                .secret(true)
                .add()
                .property()
                .name(EXPECTED_HOSTNAME_CONSOLE)
                .label("Expected Hostname")
                .helpText("Expected hostname returned by Turnstile, for example auth.example.com.")
                .type(ProviderConfigProperty.STRING_TYPE)
                .add()
                .property()
                .name(EXPECTED_ACTION_CONSOLE)
                .label("Expected Action")
                .helpText("Expected Turnstile action. Default: LOGIN.")
                .type(ProviderConfigProperty.STRING_TYPE)
                .defaultValue("LOGIN")
                .add()
                .build();
    }

    @Override
    public void init(Config.Scope scope) {
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    public static Optional<String> getSiteKey() {
        return Configuration.getOptionalValue(SITE_KEY_PROPERTY);
    }

    public static Optional<String> getSecretKey() {
        return Configuration.getOptionalValue(SECRET_KEY_PROPERTY);
    }

    public static Optional<String> getExpectedHostname() {
        return Configuration.getOptionalValue(EXPECTED_HOSTNAME_PROPERTY);
    }

    public static Optional<String> getExpectedAction() {
        return Configuration.getOptionalValue(EXPECTED_ACTION_PROPERTY);
    }
}
