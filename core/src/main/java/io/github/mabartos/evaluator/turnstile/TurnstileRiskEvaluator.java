package io.github.mabartos.evaluator.turnstile;

import io.github.mabartos.spi.evaluator.DeviceRiskEvaluator;
import io.github.mabartos.spi.evaluator.EvaluationPhase;
import io.github.mabartos.spi.engine.RiskEngine;
import io.github.mabartos.spi.level.Risk;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.apache.http.HttpStatus;
import org.apache.http.NameValuePair;
import org.apache.http.client.entity.UrlEncodedFormEntity;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpPost;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.message.BasicNameValuePair;
import org.apache.http.util.EntityUtils;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.connections.httpclient.HttpClientProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.util.JsonSerialization;
import org.keycloak.utils.StringUtil;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static io.github.mabartos.evaluator.turnstile.TurnstileAuthenticatorFactory.EXPECTED_ACTION_CONSOLE;
import static io.github.mabartos.evaluator.turnstile.TurnstileAuthenticatorFactory.EXPECTED_HOSTNAME_CONSOLE;
import static io.github.mabartos.evaluator.turnstile.TurnstileAuthenticatorFactory.SECRET_KEY_CONSOLE;
import static io.github.mabartos.evaluator.turnstile.TurnstileAuthenticatorFactory.SITE_KEY_CONSOLE;
import static io.github.mabartos.spi.evaluator.RiskEvaluator.EvaluationPhase.BEFORE_AUTHN;
import static io.github.mabartos.spi.level.Risk.Score.EXTREME;
import static io.github.mabartos.spi.level.Risk.Score.NONE;

@EvaluationPhase(BEFORE_AUTHN)
public class TurnstileRiskEvaluator extends DeviceRiskEvaluator implements Authenticator {
    private static final Logger logger = Logger.getLogger(TurnstileRiskEvaluator.class);
    private static final String SITEVERIFY_URL =
            "https://challenges.cloudflare.com/turnstile/v0/siteverify";

    protected static final String CAPTCHA_TOKEN_KEY = "adaptive-turnstile-token";
    protected static final String TURNSTILE_RESPONSE = "cf-turnstile-response";

    // The Authenticator step (authenticate()/action()) and the RiskEvaluator step (evaluate()) run as
    // separate provider instances - session.getProvider(Authenticator.class, id) and
    // session.getProvider(RiskEvaluator.class, id) are cached independently, so mutating instance fields
    // in one is never visible to the other. The values actually used to render/collect the widget are
    // persisted here so evaluate() verifies against the same secret/hostname/action, not the env defaults.
    protected static final String SECRET_KEY_NOTE = "adaptive-turnstile-secret-key";
    protected static final String EXPECTED_HOSTNAME_NOTE = "adaptive-turnstile-expected-hostname";
    protected static final String EXPECTED_ACTION_NOTE = "adaptive-turnstile-expected-action";

    private final KeycloakSession session;
    private final CloseableHttpClient httpClient;

    private String turnstileSiteKey;
    private String turnstileSecretKey;
    private String expectedHostname;
    private String expectedAction;

    public TurnstileRiskEvaluator(KeycloakSession session) {
        this.session = session;
        this.httpClient = session.getProvider(HttpClientProvider.class).getHttpClient();
        this.turnstileSiteKey = TurnstileAuthenticatorFactory.getSiteKey().orElse("");
        this.turnstileSecretKey = TurnstileAuthenticatorFactory.getSecretKey().orElse("");
        this.expectedHostname = TurnstileAuthenticatorFactory.getExpectedHostname().orElse("");
        this.expectedAction = TurnstileAuthenticatorFactory.getExpectedAction().orElse("LOGIN");
    }

    @Override
    public Risk evaluate(@Nonnull RealmModel realm) {
        var authenticationSession = session.getContext().getAuthenticationSession();
        if (authenticationSession == null) {
            return Risk.invalid("Cannot find authentication session");
        }

        String token = authenticationSession.getAuthNote(CAPTCHA_TOKEN_KEY);
        if (StringUtil.isBlank(token)) {
            return Risk.invalid("Cannot find stored Turnstile token");
        }

        String secretKey = noteOrDefault(authenticationSession, SECRET_KEY_NOTE, turnstileSecretKey);
        String hostname = noteOrDefault(authenticationSession, EXPECTED_HOSTNAME_NOTE, expectedHostname);
        String action = noteOrDefault(authenticationSession, EXPECTED_ACTION_NOTE, expectedAction);

        if (StringUtil.isBlank(secretKey)) {
            return Risk.invalid("Turnstile configuration is not valid");
        }

        try (CloseableHttpResponse response = httpClient.execute(buildVerificationRequest(token, secretKey))) {
            int statusCode = response.getStatusLine().getStatusCode();
            if (statusCode != HttpStatus.SC_OK) {
                logger.warnf("Turnstile Siteverify returned HTTP %d: %s",
                        statusCode, response.getStatusLine());
                EntityUtils.consumeQuietly(response.getEntity());
                return Risk.invalid("Cannot verify Turnstile token");
            }

            TurnstileVerificationResponse verification = JsonSerialization.readValue(
                    response.getEntity().getContent(),
                    TurnstileVerificationResponse.class
            );

            logger.tracef(
                    "Turnstile verification response: success=%s, hostname=%s, action=%s, errors=%s",
                    verification.success,
                    verification.hostname,
                    verification.action,
                    verification.errorCodes
            );

            return assessVerification(verification, hostname, action);
        } catch (Exception exception) {
            logger.error("Cannot evaluate Cloudflare Turnstile", exception);
            return Risk.invalid("Cannot evaluate Cloudflare Turnstile");
        }
    }

    private static String noteOrDefault(AuthenticationSessionModel authenticationSession, String note, String defaultValue) {
        String value = authenticationSession.getAuthNote(note);
        return StringUtil.isNotBlank(value) ? value : defaultValue;
    }

    static Risk assessVerification(
            @Nullable TurnstileVerificationResponse verification,
            @Nullable String expectedHostname,
            @Nullable String expectedAction
    ) {
        if (verification == null || !verification.success) {
            return Risk.of(EXTREME, "Turnstile token validation failed");
        }

        if (StringUtil.isNotBlank(expectedHostname)
                && !expectedHostname.equalsIgnoreCase(verification.hostname)) {
            return Risk.of(EXTREME, "Turnstile hostname does not match");
        }

        if (StringUtil.isNotBlank(expectedAction)
                && !expectedAction.equals(verification.action)) {
            return Risk.of(EXTREME, "Turnstile action does not match");
        }

        return Risk.of(NONE, "Turnstile token is valid");
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        setAuthenticatorConfig(context);

        if (!configIsValid()) {
            logger.warn("Cannot obtain Cloudflare Turnstile configuration; ignoring this evaluator");
            context.success();
            return;
        }

        Response response = context.form()
                .setAttribute("turnstileSiteKey", turnstileSiteKey)
                .setAttribute("turnstileAction", expectedAction)
                .createForm("turnstile-risk-evaluator.ftl");
        context.challenge(response);
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        setAuthenticatorConfig(context);

        MultivaluedMap<String, String> formData =
                context.getHttpRequest().getDecodedFormParameters();
        String receivedCaptcha = formData.getFirst(TURNSTILE_RESPONSE);

        if (StringUtil.isBlank(receivedCaptcha)) {
            logger.warn("Turnstile form was submitted without a token");
            context.getAuthenticationSession().removeAuthNote(CAPTCHA_TOKEN_KEY);
            context.failureChallenge(
                    AuthenticationFlowError.INVALID_CREDENTIALS,
                    context.form()
                            .setError("Turnstile verification token is missing")
                            .setAttribute("turnstileSiteKey", turnstileSiteKey)
                            .setAttribute("turnstileAction", expectedAction)
                            .createForm("turnstile-risk-evaluator.ftl")
            );
            return;
        }

        context.getAuthenticationSession().setAuthNote(CAPTCHA_TOKEN_KEY, receivedCaptcha);
        reevaluateBeforeAuthnRisk(context);
        context.success();
    }

    private void reevaluateBeforeAuthnRisk(AuthenticationFlowContext context) {
        RiskEngine riskEngine = session.getProvider(RiskEngine.class);
        if (riskEngine == null) {
            logger.error("Cannot reevaluate risk after receiving a Turnstile token: RiskEngine not found");
            return;
        }

        /*
         * The authentication flow may already have evaluated BEFORE_AUTHN before
         * displaying this challenge. Re-evaluate after storing the token so the
         * Turnstile result replaces that earlier token-less score.
         */
        riskEngine.evaluateRisk(BEFORE_AUTHN, context.getRealm(), null);
    }

    @Override
    public boolean requiresUser() {
        return false;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return false;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
    }

    protected boolean configIsValid() {
        return StringUtil.isNotBlank(turnstileSiteKey)
                && StringUtil.isNotBlank(turnstileSecretKey);
    }

    protected void setAuthenticatorConfig(AuthenticationFlowContext context) {
        if (context.getAuthenticatorConfig() != null
                && context.getAuthenticatorConfig().getConfig() != null) {
            Map<String, String> config = context.getAuthenticatorConfig().getConfig();
            turnstileSiteKey = valueOrCurrent(config.get(SITE_KEY_CONSOLE), turnstileSiteKey);
            turnstileSecretKey = valueOrCurrent(config.get(SECRET_KEY_CONSOLE), turnstileSecretKey);
            expectedHostname = valueOrCurrent(config.get(EXPECTED_HOSTNAME_CONSOLE), expectedHostname);
            expectedAction = valueOrCurrent(config.get(EXPECTED_ACTION_CONSOLE), expectedAction);
        }

        // Persist the effective values so evaluate() - running as a separately cached RiskEvaluator
        // instance - verifies against exactly what this execution rendered/accepted.
        AuthenticationSessionModel authenticationSession = context.getAuthenticationSession();
        authenticationSession.setAuthNote(SECRET_KEY_NOTE, turnstileSecretKey);
        authenticationSession.setAuthNote(EXPECTED_HOSTNAME_NOTE, expectedHostname);
        authenticationSession.setAuthNote(EXPECTED_ACTION_NOTE, expectedAction);
    }

    private static String valueOrCurrent(String configuredValue, String currentValue) {
        return StringUtil.isNotBlank(configuredValue) ? configuredValue : currentValue;
    }

    protected HttpPost buildVerificationRequest(String token, String secretKey) {
        HttpPost request = new HttpPost(SITEVERIFY_URL);
        List<NameValuePair> parameters = new ArrayList<>();
        parameters.add(new BasicNameValuePair("secret", secretKey));
        parameters.add(new BasicNameValuePair("response", token));

        String remoteAddress = session.getContext().getConnection().getRemoteAddr();
        if (StringUtil.isNotBlank(remoteAddress)) {
            parameters.add(new BasicNameValuePair("remoteip", remoteAddress));
        }

        request.setEntity(new UrlEncodedFormEntity(parameters, StandardCharsets.UTF_8));
        request.setHeader("Content-Type", "application/x-www-form-urlencoded");
        return request;
    }

    @com.fasterxml.jackson.annotation.JsonIgnoreProperties(ignoreUnknown = true)
    public static class TurnstileVerificationResponse {
        public boolean success;
        public String hostname;
        public String action;
        public String cdata;
        public String challenge_ts;

        @com.fasterxml.jackson.annotation.JsonProperty("error-codes")
        public List<String> errorCodes;
    }
}
