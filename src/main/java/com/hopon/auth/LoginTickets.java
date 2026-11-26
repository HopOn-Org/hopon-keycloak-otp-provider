package com.hopon.auth;

import org.keycloak.models.KeycloakSession;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Pattern;

public final class LoginTickets {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Pattern PKCE =
            Pattern.compile("^[A-Za-z0-9_-]{43}$");

    private static final String PREFIX = "hopon-login-ticket:";
    private static final long LIFETIME_SECONDS = 60;

    private LoginTickets() {}

    public static boolean validChallenge(String challenge) {
        return challenge != null
                && PKCE.matcher(challenge).matches();
    }

    public static String create(
            KeycloakSession session,
            String realmId,
            String clientId,
            String keycloakUserId,
            String codeChallenge
    ) {
        if (!validChallenge(codeChallenge)
                || !AppClients.supported(clientId)
                || realmId == null || realmId.isBlank()
                || keycloakUserId == null
                || keycloakUserId.isBlank()) {
            throw new IllegalArgumentException("Invalid login ticket data");
        }

        byte[] random = new byte[32];
        RANDOM.nextBytes(random);

        String ticket = Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(random);

        Map<String, String> data = new HashMap<>();
        data.put("realm_id", realmId);
        data.put("client_id", clientId);
        data.put("user_id", keycloakUserId);
        data.put("code_challenge", codeChallenge);

        session.singleUseObjects().put(
                PREFIX + ticket,
                LIFETIME_SECONDS,
                data
        );

        return ticket;
    }

    public static Map<String, String> consume(
            KeycloakSession session,
            String ticket
    ) {
        if (ticket == null || !PKCE.matcher(ticket).matches()) {
            return null;
        }

        return session.singleUseObjects()
                .remove(PREFIX + ticket);
    }
}
