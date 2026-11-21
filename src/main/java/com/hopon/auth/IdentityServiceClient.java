package com.hopon.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

public final class IdentityServiceClient {

    private static final ObjectMapper JSON = new ObjectMapper();

    private final HttpClient client;
    private final String baseUrl;
    private final String internalToken;

    public IdentityServiceClient() {
        String configuredUrl = System.getenv("HOPON_IDENTITY_URL");
        String configuredToken = System.getenv("HOPON_INTERNAL_TOKEN");

        if (configuredUrl == null || configuredUrl.isBlank()
                || configuredToken == null || configuredToken.isBlank()) {
            throw new IllegalStateException(
                    "HOPON_IDENTITY_URL and HOPON_INTERNAL_TOKEN are required"
            );
        }

        URI uri = URI.create(configuredUrl);
        if (!"http".equals(uri.getScheme())
                && !"https".equals(uri.getScheme())) {
            throw new IllegalStateException("Invalid identity service URL");
        }

        this.baseUrl = configuredUrl.replaceAll("/+$", "");
        this.internalToken = configuredToken;

        this.client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(3))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    public JsonNode requestOTP(JsonNode body) throws Exception {
        return post("/internal/auth/otp/request", body);
    }

    public JsonNode verifyOTP(JsonNode body) throws Exception {
        return post("/internal/auth/otp/verify", body);
    }

    public JsonNode registerPassenger(JsonNode body) throws Exception {
        return post("/internal/auth/passenger/register", body);
    }

    private JsonNode post(String path, JsonNode body) throws Exception {
        String payload = JSON.writeValueAsString(body);

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + path))
                .timeout(Duration.ofSeconds(8))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .header("X-HopOn-Internal-Token", internalToken)
                .POST(HttpRequest.BodyPublishers.ofString(payload))
                .build();

        HttpResponse<String> response = client.send(
                request,
                HttpResponse.BodyHandlers.ofString()
        );

        int status = response.statusCode();

        if (status < 200 || status >= 300) {
            throw new IdentityException(status);
        }

        String responseBody = response.body();

        if (responseBody == null || responseBody.length() > 65536) {
            throw new IOException("Invalid identity service response size");
        }

        return JSON.readTree(responseBody);
    }

    public static final class IdentityException extends Exception {
        private final int status;

        public IdentityException(int status) {
            super("Identity service returned HTTP " + status);
            this.status = status;
        }

        public int status() {
            return status;
        }
    }
}
