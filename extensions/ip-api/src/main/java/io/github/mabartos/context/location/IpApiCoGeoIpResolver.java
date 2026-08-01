package io.github.mabartos.context.location;

import io.github.mabartos.context.ip.IPAddress;
import io.github.mabartos.context.location.geoip.GeoIpResolver;
import io.github.mabartos.context.location.geoip.GeoIpResolverIds;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import org.apache.http.client.utils.URIBuilder;
import org.jboss.logging.Logger;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.util.JsonSerialization;
import org.keycloak.utils.StringUtil;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Optional;

/**
 * GeoIP via <a href="https://ipapi.co">ipapi.co</a> ({@code GET https://ipapi.co/{ip}/json/?token=...}).
 * <p>Resolver id (see {@link #id()}) distinguishes {@value GeoIpResolverIds#IPAPI_CO_FREE} (no token)
 * from {@value GeoIpResolverIds#IPAPI_CO_PRO} (token required when building the chain).</p>
 */
final class IpApiCoGeoIpResolver implements GeoIpResolver {

    private static final String ORIGIN = "https://ipapi.co";

    private static final Logger log = Logger.getLogger(IpApiCoGeoIpResolver.class);

    private final String resolverId;
    @Nullable
    private final String token;

    IpApiCoGeoIpResolver(@Nonnull String resolverId, @Nullable String token) {
        this.resolverId = resolverId;
        this.token = token != null && !token.isBlank() ? token.trim() : null;
    }

    @Override
    @Nonnull
    public String id() {
        return resolverId;
    }

    @Override
    public Optional<LocationData> resolve(KeycloakSession session, RealmModel realm, IPAddress ip) {
        try {
            URI uri = buildUri(ip, token);
            return GeoIpHttp.getJsonStream(session, uri).flatMap(stream -> {
                try {
                    return toLocationOrEmpty(JsonSerialization.readValue(stream, IpApiLocationData.class));
                } catch (Exception e) {
                    log.warnf(e, "ipapi.co JSON parse failed for %s", ip);
                    return Optional.empty();
                }
            });
        } catch (URISyntaxException e) {
            log.errorf(e, "Invalid ipapi.co URI");
            return Optional.empty();
        }
    }

    static URI buildUri(IPAddress ip, @Nullable String token) throws URISyntaxException {
        // The IP is already percent-encoded. Passing it through URIBuilder.setPath() would encode '%' again,
        // producing %253A for IPv6 and causing the provider to receive an invalid address.
        URIBuilder uriBuilder = new URIBuilder(
                URI.create(ORIGIN + "/" + GeoIpHttp.encodeIpForPath(ip) + "/json/"));
        if (token != null && !token.isBlank()) {
            uriBuilder.addParameter("token", token.trim());
        }
        return uriBuilder.build();
    }

    static Optional<LocationData> toLocationOrEmpty(IpApiLocationData data) {
        if (data == null || !StringUtil.isNotBlank(data.getCountry())) {
            return Optional.empty();
        }
        return Optional.of(data);
    }
}
