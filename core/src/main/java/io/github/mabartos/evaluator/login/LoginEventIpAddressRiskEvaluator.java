package io.github.mabartos.evaluator.login;

import io.github.mabartos.context.UserContexts;
import io.github.mabartos.context.device.DeviceRepresentationContext;
import io.github.mabartos.context.ip.IpAddressUtils;
import io.github.mabartos.context.user.KcLoginEventsContextFactory;
import io.github.mabartos.context.user.LoginEventsContext;
import io.github.mabartos.spi.level.Risk;
import io.github.mabartos.spi.evaluator.EvaluationPhase;
import io.github.mabartos.spi.evaluator.AbstractRiskEvaluator;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import org.keycloak.events.Event;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import java.util.List;

import static io.github.mabartos.spi.evaluator.RiskEvaluator.EvaluationPhase.USER_KNOWN;

import static io.github.mabartos.spi.level.Risk.Score.HIGH;
import static io.github.mabartos.spi.level.Risk.Score.NEGATIVE_LOW;
import static io.github.mabartos.spi.level.Risk.Score.SMALL;
import static io.github.mabartos.spi.level.Risk.Score.VERY_SMALL;

/**
 * Evaluates risk based on successful login IP history.
 *
 * Supports:
 * - Exact IPv4 and IPv6 address matching.
 * - IPv6 /64 network matching.
 * - Normalized binary address comparison.
 *
 * A familiar IPv6 network is a weaker signal than
 * a familiar exact IP address.
 */
@EvaluationPhase(USER_KNOWN)
public class LoginEventIpAddressRiskEvaluator
        extends AbstractRiskEvaluator {

    private static final int MIN_LOGIN_HISTORY = 4;
    private static final int MIN_PREFIX_OCCURRENCES = 2;

    private final LoginEventsContext loginEventsContext;
    private final DeviceRepresentationContext deviceContext;

    public LoginEventIpAddressRiskEvaluator(
            KeycloakSession session
    ) {
        this.loginEventsContext = UserContexts.getContext(
                session,
                KcLoginEventsContextFactory.PROVIDER_ID
        );

        this.deviceContext = UserContexts.getContext(
                session,
                DeviceRepresentationContext.class
        );
    }

    /**
     * Evaluate the current IP against successful login history.
     */
    protected static Risk evaluateIpHistory(
            String currentIp,
            List<String> historicalIps
    ) {
        if (!IpAddressUtils.isValidLiteralAddress(currentIp)) {
            return Risk.invalid("No valid current IP address");
        }

        if (historicalIps == null || historicalIps.isEmpty()) {
            return Risk.invalid("No login events");
        }

        List<String> validIps = historicalIps.stream()
                .filter(IpAddressUtils::isValidLiteralAddress)
                .toList();

        if (validIps.isEmpty()) {
            return Risk.invalid("No valid historical IP addresses");
        }

        int historySize = validIps.size();

        // At least one third of the valid login history.
        long threshold = Math.max(
                2,
                (historySize + 2L) / 3
        );

        long exactOccurrences = validIps.stream()
                .filter(ip ->
                        IpAddressUtils.isSameIp(currentIp, ip)
                )
                .count();

        // Exact IP address match
        if (exactOccurrences > 0) {

            if (historySize < MIN_LOGIN_HISTORY) {
                return Risk.invalid("Not enough login history");
            }

            if (exactOccurrences >= threshold) {
                return Risk.of(
                        NEGATIVE_LOW,
                        "Frequently used exact IP address"
                                + " - trust signal"
                );
            }

            return Risk.of(
                    VERY_SMALL,
                    "Exact IP address seen occasionally"
            );
        }

        // IPv6 /64 prefix match
        long prefixOccurrences = validIps.stream()
                .filter(ip ->
                        IpAddressUtils.isSameIpv6Prefix(
                                currentIp,
                                ip
                        )
                )
                .count();

        if (prefixOccurrences >= MIN_PREFIX_OCCURRENCES
                && historySize >= MIN_LOGIN_HISTORY) {

            if (prefixOccurrences >= threshold) {
                return Risk.of(
                        VERY_SMALL,
                        "Frequently used IPv6 /64 network"
                );
            }

            return Risk.of(
                    SMALL,
                    "IPv6 /64 network seen occasionally"
            );
        }

        if (prefixOccurrences > 0) {
            return Risk.of(
                    HIGH,
                    "IPv6 /64 network has insufficient login history"
            );
        }

        return Risk.of(
                HIGH,
                "IP address and network never seen before"
        );
    }

    @Override
    public Risk evaluate(
            @Nonnull RealmModel realm,
            @Nullable UserModel knownUser
    ) {
        if (knownUser == null) {
            return Risk.invalid("User is null");
        }

        var deviceRepresentation = deviceContext
                .getData(realm, knownUser)
                .orElse(null);

        if (deviceRepresentation == null) {
            return Risk.invalid("No device information");
        }

        String currentIp = deviceRepresentation.getIpAddress();

        var events = loginEventsContext
                .getData(realm, knownUser)
                .orElse(null);

        if (events == null || events.isEmpty()) {
            return Risk.invalid("No login events");
        }

        List<String> historicalIps = events.stream()
                .map(Event::getIpAddress)
                .toList();

        return evaluateIpHistory(
                currentIp,
                historicalIps
        );
    }
}
