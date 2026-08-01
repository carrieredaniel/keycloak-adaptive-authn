package io.github.mabartos.context.location;

import io.github.mabartos.context.ip.IPAddress;
import org.junit.jupiter.api.Test;
import org.keycloak.util.JsonSerialization;

import java.net.URI;
import java.util.Optional;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;

class IpApiComGeoIpResolverTest {

    @Test
    void buildUri_encodesIpv6ExactlyOnceForFreeResolver() throws Exception {
        URI uri = IpApiComGeoIpResolver.buildUri(IPAddress.parse("2001:db8::1"), null);

        assertThat(uri.toASCIIString(), is(
                "http://ip-api.com/json/2001%3Adb8%3A0%3A0%3A0%3A0%3A0%3A1"));
    }

    @Test
    void buildUri_preservesIpv6EncodingWhenAddingProKey() throws Exception {
        URI uri = IpApiComGeoIpResolver.buildUri(IPAddress.parse("2001:db8::1"), " secret key ");

        assertThat(uri.toASCIIString(), is(
                "https://pro.ip-api.com/json/2001%3Adb8%3A0%3A0%3A0%3A0%3A0%3A1?key=secret+key"));
    }

    @Test
    void toLocationOrEmpty_returnsDataForSuccessfulResponse() throws Exception {
        IpApiComLocationData data = JsonSerialization.readValue(
                """
                {"status":"success","country":"Germany","city":"Berlin"}
                """,
                IpApiComLocationData.class);

        Optional<LocationData> location = IpApiComGeoIpResolver.toLocationOrEmpty(data);

        assertThat(location.isPresent(), is(true));
        assertThat(location.get().getCountry(), is("Germany"));
        assertThat(location.get().getCity(), is("Berlin"));
    }

    @Test
    void toLocationOrEmpty_returnsEmptyForFailStatus() throws Exception {
        IpApiComLocationData data = JsonSerialization.readValue(
                """
                {"status":"fail","message":"invalid query"}
                """,
                IpApiComLocationData.class);

        assertThat(IpApiComGeoIpResolver.toLocationOrEmpty(data).isEmpty(), is(true));
    }

    @Test
    void toLocationOrEmpty_returnsEmptyForNullPayload() {
        assertThat(IpApiComGeoIpResolver.toLocationOrEmpty(null).isEmpty(), is(true));
    }

    @Test
    void toLocationOrEmpty_returnsEmptyWhenCountryBlank() throws Exception {
        IpApiComLocationData data = JsonSerialization.readValue(
                """
                {"status":"success","country":"  ","city":"Paris"}
                """,
                IpApiComLocationData.class);

        assertThat(IpApiComGeoIpResolver.toLocationOrEmpty(data).isEmpty(), is(true));
    }
}
