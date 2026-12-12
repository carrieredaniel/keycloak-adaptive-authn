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
package io.github.mabartos.context.ip;

import io.github.mabartos.context.device.DeviceRepresentationContext;
import jakarta.ws.rs.core.HttpHeaders;
import org.keycloak.common.util.CollectionUtil;
import org.keycloak.models.RealmModel;
import org.keycloak.representations.account.DeviceRepresentation;
import org.keycloak.utils.StringUtil;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class IpAddressUtils {

    public static final Pattern IP_PATTERN = Pattern.compile("(\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})");
    public static final Pattern FORWARDED_FOR_PATTERN = Pattern.compile("for=([^;]+)");

    public static boolean isInRange(RealmModel realm, DeviceRepresentationContext context, List<String> list) {
        if (CollectionUtil.isEmpty(list)) throw new IllegalArgumentException("Cannot parse IP Address");

        return list.stream()
                .filter(f -> f.contains("-"))
                .anyMatch(f -> manageRange(realm, context, f));
    }

    private static boolean manageRange(RealmModel realm, DeviceRepresentationContext context, String ipAddress) {
        var items = ipAddress.split("-");
        if (items.length != 2) {
            throw new IllegalArgumentException("Invalid IP Address range format");
        }

        var start = IPAddress.parse(items[0].trim());
        var end = IPAddress.parse(items[1].trim());
        if (start == null || end == null) {
            throw new IllegalArgumentException("Cannot parse IP Address range");
        }

        var deviceIp = context.getData(realm)
                .map(DeviceRepresentation::getIpAddress)
                .filter(StringUtil::isNotBlank);

        if (deviceIp.isEmpty()) throw new IllegalArgumentException("Cannot obtain IP Address");

        var ip = IPAddress.parse(deviceIp.get());
        if (ip == null) throw new IllegalArgumentException("Cannot parse device IP Address");

        return ip.isInRange(start, end);
    }

    public static Optional<IPAddress> getIpAddress(String ipAddress) {
        return Optional.ofNullable(IPAddress.parse(ipAddress));
    }

    private static IPAddress parseForwardedHeader(String header, Pattern pattern) {
        Matcher matcher = pattern.matcher(header);
        if (matcher.find()) {
            var ip = IpAddressUtils.getIpAddress(matcher.group(1));
            if (ip.isPresent()) {
                return ip.get();
            }
        }
        return null;
    }

    public static Optional<IPAddress> getIpAddressFromHeader(HttpHeaders headers, String headerName, Pattern pattern) {
        return Optional.ofNullable(headers.getRequestHeader(headerName))
                .flatMap(h -> h.stream().findFirst())
                .map(h -> List.of(h.split(",")))
                .stream()
                .flatMap(Collection::stream)
                .findFirst()
                .map(f -> parseForwardedHeader(f, pattern));
    }
    private static final int IPV6_PREFIX_BYTES = 8;

    /**
     * Parse a literal IPv4 or IPv6 address without DNS lookups.
     *
     * IPv4-mapped IPv6 addresses are normalized to IPv4.
     */
    public static byte[] parseLiteralAddress(String ip) {
        if (ip == null || ip.isBlank()) {
            return null;
        }

        String address = ip.trim();

        // IPv6 literal
        if (address.contains(":")) {
            if (!address.matches("[0-9a-fA-F:.]+")) {
                return null;
            }

            try {
                return InetAddress.getByName(address).getAddress();
            } catch (UnknownHostException e) {
                return null;
            }
        }

        // IPv4 literal
        String[] parts = address.split("\\.", -1);

        if (parts.length != 4) {
            return null;
        }

        byte[] result = new byte[4];

        for (int i = 0; i < parts.length; i++) {
            if (!parts[i].matches("[0-9]{1,3}")) {
                return null;
            }

            int value = Integer.parseInt(parts[i]);

            if (value > 255) {
                return null;
            }

            result[i] = (byte) value;
        }

        return result;
    }

    /**
     * Check whether an address is a valid IP literal.
     */
    public static boolean isValidLiteralAddress(String ip) {
        return parseLiteralAddress(ip) != null;
    }

    /**
     * Compare complete IP addresses.
     */
    public static boolean isSameIp(String first, String second) {
        byte[] firstAddress = parseLiteralAddress(first);
        byte[] secondAddress = parseLiteralAddress(second);

        return firstAddress != null
                && secondAddress != null
                && Arrays.equals(firstAddress, secondAddress);
    }

    /**
     * Compare IPv6 addresses using their first 64 bits.
     *
     * IPv4 addresses are deliberately excluded.
     */
    public static boolean isSameIpv6Prefix(
            String first,
            String second
    ) {
        byte[] firstAddress = parseLiteralAddress(first);
        byte[] secondAddress = parseLiteralAddress(second);

        if (firstAddress == null || secondAddress == null) {
            return false;
        }

        if (firstAddress.length != 16
                || secondAddress.length != 16) {
            return false;
        }

        // Do not infer network familiarity from local addresses.
        if (isLocalIpv6(firstAddress)
                || isLocalIpv6(secondAddress)) {
            return false;
        }

        return Arrays.equals(
                firstAddress, 0, IPV6_PREFIX_BYTES,
                secondAddress, 0, IPV6_PREFIX_BYTES
        );
    }

    /**
     * Exclude link-local, multicast, unspecified and loopback
     * IPv6 addresses from prefix-based matching.
     */
    private static boolean isLocalIpv6(byte[] address) {
        try {
            InetAddress ip = InetAddress.getByAddress(address);

            return ip.isLinkLocalAddress()
                    || ip.isLoopbackAddress()
                    || ip.isAnyLocalAddress()
                    || ip.isMulticastAddress();

        } catch (UnknownHostException e) {
            return true;
        }
    }

    /**
     * IPv4: exact address comparison.
     * IPv6: exact address or matching /64 prefix.
     */
    public static boolean isSameNetwork(
            String first,
            String second
    ) {
        return isSameIp(first, second)
                || isSameIpv6Prefix(first, second);
    }
}
