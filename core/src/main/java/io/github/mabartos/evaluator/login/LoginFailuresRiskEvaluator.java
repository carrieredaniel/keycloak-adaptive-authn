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
package io.github.mabartos.evaluator.login;

import io.github.mabartos.context.ip.IPAddress;
import io.github.mabartos.context.UserContexts;
import io.github.mabartos.context.ip.client.IpAddressContext;
import io.github.mabartos.spi.level.Risk;
import io.github.mabartos.spi.evaluator.EvaluationPhase;
import io.github.mabartos.spi.evaluator.AbstractRiskEvaluator;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import org.keycloak.common.util.Time;
import org.keycloak.events.Event;
import org.keycloak.events.EventStoreProvider;
import org.keycloak.events.EventType;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import java.time.Duration;
import java.util.List;

import static io.github.mabartos.spi.evaluator.RiskEvaluator.EvaluationPhase.USER_KNOWN;

import static io.github.mabartos.spi.level.Risk.Score.HIGH;
import static io.github.mabartos.spi.level.Risk.Score.MEDIUM;
import static io.github.mabartos.spi.level.Risk.Score.NEGATIVE_LOW;
import static io.github.mabartos.spi.level.Risk.Score.NONE;
import static io.github.mabartos.spi.level.Risk.Score.SMALL;
import static io.github.mabartos.spi.level.Risk.Score.VERY_HIGH;

import io.github.mabartos.context.ip.IpAddressUtils;

/**
 * Risk evaluator for detecting suspicious login failures
 * and potential brute-force attacks.
 *
 * Features:
 * - Time-based evaluation of recent login failures.
 * - Exact IPv4 address comparison.
 * - IPv6 /64 network comparison.
 * - No persistent IP mismatch penalty for historical failures.
 * - Limited mitigation based on successful login history.
 */
@EvaluationPhase(USER_KNOWN)
public class LoginFailuresRiskEvaluator extends AbstractRiskEvaluator {

    private static final int MAX_EVENTS = 90;
    private static final int MAX_SUCCESSFUL_LOGINS = 30;

    private static final Duration RECENT_WINDOW =
            Duration.ofMinutes(1);

    private static final Duration HIGH_RISK_WINDOW =
            Duration.ofMinutes(5);

    private static final Duration IP_MISMATCH_WINDOW =
            Duration.ofMinutes(15);

    private final EventStoreProvider eventStore;
    private final IpAddressContext ipAddressContext;

    public LoginFailuresRiskEvaluator(KeycloakSession session) {
        this.eventStore =
                session.getProvider(EventStoreProvider.class);

        this.ipAddressContext =
                UserContexts.getContext(
                        session,
                        IpAddressContext.class
                );
    }

    /**
     * Evaluate the number of recent login failures.
     */
    protected static Risk getRiskLoginFailures(int failuresCount) {

        if (failuresCount <= 3) {
            return Risk.of(NONE);

        } else if (failuresCount <= 7) {
            return Risk.of(
                    SMALL,
                    failuresCount + " recent login failures"
            );

        } else if (failuresCount < 15) {
            return Risk.of(
                    MEDIUM,
                    failuresCount + " recent login failures"
            );

        } else if (failuresCount < 25) {
            return Risk.of(
                    HIGH,
                    failuresCount + " recent login failures"
            );

        } else {
            return Risk.of(
                    VERY_HIGH,
                    failuresCount
                            + " recent login failures"
                            + " - possible brute-force attack"
            );
        }
    }

    /**
     * Evaluate how recently the last login failure occurred.
     */
    protected static Risk getRiskLastFailureTime(
            long lastFailureTime,
            long now
    ) {

        if (lastFailureTime <= 0 || lastFailureTime > now) {
            return Risk.of(NONE);
        }

        long elapsed = now - lastFailureTime;

        if (elapsed < HIGH_RISK_WINDOW.toMillis()) {
            return Risk.of(
                    MEDIUM,
                    "Login failure within the last 5 minutes"
            );
        }

        if (elapsed < IP_MISMATCH_WINDOW.toMillis()) {
            return Risk.of(
                    SMALL,
                    "Login failure within the last 15 minutes"
            );
        }

        return Risk.of(NONE);
    }

    /**
     * Retrieve the current client IP address.
     */
    protected String getCurrentIp(
            RealmModel realm,
            UserModel knownUser
    ) {

        return ipAddressContext
                .getData(realm, knownUser)
                .map(IPAddress::toString)
                .orElse("");
    }

    /**
     * Evaluate an IP mismatch in the context of a recent failure.
     *
     * IPv6 privacy addresses within the same /64 network
     * do not introduce additional risk.
     */
    protected static Risk getRiskLastIP(
            String currentIp,
            String lastIP
    ) {

        if (!IpAddressUtils.isValidLiteralAddress(currentIp)
                || !IpAddressUtils.isValidLiteralAddress(lastIP)) {

            return Risk.invalid(
                    "Not enough valid IP address information"
            );
        }

        if (IpAddressUtils.isSameIp(currentIp, lastIP)) {
            return Risk.of(NONE);
        }

        if (IpAddressUtils.isSameIpv6Prefix(currentIp, lastIP)) {
            return Risk.of(
                    NONE,
                    "IPv6 address changed within the same /64 network"
            );
        }

        return Risk.of(
                MEDIUM,
                "Request from a different network"
                        + " after a recent login failure"
        );
    }

    /**
     * Limited mitigation for a previously successful exact IP.
     *
     * A known IPv6 /64 network alone is not sufficient
     * to mitigate a high brute-force risk.
     *
     * VERY_HIGH -> HIGH
     * HIGH      -> MEDIUM
     */
    protected Risk mitigateWithKnownIp(
            Risk currentRisk,
            RealmModel realm,
            UserModel knownUser
    ) {

        String currentIp = getCurrentIp(realm, knownUser);

        if (!IpAddressUtils.isValidLiteralAddress(currentIp)) {
            return currentRisk;
        }

        boolean knownIp;

        try (var events = eventStore.createQuery()
                .realm(realm.getId())
                .user(knownUser.getId())
                .type(EventType.LOGIN)
                .maxResults(MAX_SUCCESSFUL_LOGINS)
                .orderByDescTime()
                .getResultStream()) {

            knownIp = events
                    .map(Event::getIpAddress)
                    .anyMatch(ip -> IpAddressUtils.isSameIp(currentIp, ip));
        }

        return applyKnownIpMitigation(currentRisk, knownIp);
    }

    protected static Risk applyKnownIpMitigation(
            Risk currentRisk,
            boolean knownIp
    ) {

        if (!knownIp) {
            return currentRisk;
        }

        String reason = currentRisk.getReason().orElse("")
                + " (limited mitigation: known successful IP)";

        if (currentRisk.getScore() == VERY_HIGH) {
            return Risk.of(HIGH, reason);
        }

        if (currentRisk.getScore() == HIGH) {
            return Risk.of(MEDIUM, reason);
        }

        return currentRisk;
    }

    protected static Risk evaluateFailureHistory(
            List<Event> failureEvents,
            String currentIp,
            long now
    ) {

        if (failureEvents == null) {
            return Risk.invalid("No failure history available");
        }

        if (failureEvents.isEmpty()) {
            return Risk.of(
                    NEGATIVE_LOW,
                    "No login failures recorded - trust signal"
            );
        }

        long recentWindowStart =
                now - RECENT_WINDOW.toMillis();

        long ipMismatchWindowStart =
                now - IP_MISMATCH_WINDOW.toMillis();

        // Ignore invalid or future timestamps.
        Event lastFailure = failureEvents.stream()
                .filter(event -> event != null)
                .filter(event -> event.getTime() > 0)
                .filter(event -> event.getTime() <= now)
                .max(java.util.Comparator.comparingLong(Event::getTime))
                .orElse(null);

        if (lastFailure == null) {
            return Risk.invalid("No valid failure timestamps");
        }

        // Failures exactly 15 minutes old are also expired.
        if (lastFailure.getTime() <= ipMismatchWindowStart) {
            return Risk.of(
                    NONE,
                    "No login failures within the last 15 minutes"
            );
        }

        int recentFailures = (int) failureEvents.stream()
                .filter(event -> event != null)
                .filter(event ->
                        event.getTime() > recentWindowStart
                                && event.getTime() <= now
                )
                .count();

        Risk resultRisk = Risk.of(NONE);

        resultRisk = resultRisk.max(
                getRiskLoginFailures(recentFailures)
        );

        resultRisk = resultRisk.max(
                getRiskLastFailureTime(
                        lastFailure.getTime(),
                        now
                )
        );

        resultRisk = resultRisk.max(
                getRiskLastIP(
                        currentIp,
                        lastFailure.getIpAddress()
                )
        );

        return resultRisk;
    }

    @Override
    public Risk evaluate(
            @Nonnull RealmModel realm,
            @Nullable UserModel knownUser
    ) {

        if (knownUser == null) {
            return Risk.invalid("User is null");
        }

        if (eventStore == null) {
            return Risk.invalid("Event store unavailable");
        }

        long now = Time.currentTimeMillis();

        List<Event> failureEvents;

        try (var events = eventStore.createQuery()
                .realm(realm.getId())
                .user(knownUser.getId())
                .type(EventType.LOGIN_ERROR)
                .maxResults(MAX_EVENTS)
                .orderByDescTime()
                .getResultStream()) {

            failureEvents = events.toList();
        }

        String currentIp = failureEvents.isEmpty()
                ? ""
                : getCurrentIp(realm, knownUser);

        Risk resultRisk = evaluateFailureHistory(
                failureEvents,
                currentIp,
                now
        );

        if (resultRisk.getScore() == HIGH
                || resultRisk.getScore() == VERY_HIGH) {

            resultRisk = mitigateWithKnownIp(
                    resultRisk,
                    realm,
                    knownUser
            );
        }

        return resultRisk;
    }
}
