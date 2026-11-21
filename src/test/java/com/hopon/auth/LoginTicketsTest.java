package com.hopon.auth;

import org.junit.jupiter.api.Test;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.SingleUseObjectProvider;
import java.util.Map;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class LoginTicketsTest {
    @Test void rfc7636S256VectorAndInvalidProofs() {
        String verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        String challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assertTrue(LoginTicketGrant.matches(verifier, challenge));
        for (String bad : new String[]{"", "short", "a".repeat(129), "!".repeat(43), verifier + "x"}) {
            assertFalse(LoginTicketGrant.matches(bad, challenge));
        }
        assertFalse(LoginTicketGrant.matches(null, challenge));
        assertFalse(LoginTicketGrant.matches(verifier, null));
        assertFalse(LoginTicketGrant.matches(verifier, "a".repeat(43)));
    }

    @Test void issuanceBindsOriginalProofAndUsesSixtySecondStoreTtl() {
        var session = mock(KeycloakSession.class);
        var store = mock(SingleUseObjectProvider.class);
        when(session.singleUseObjects()).thenReturn(store);
        String challenge = "a".repeat(43);
        String ticket = LoginTickets.create(session, "realm", LoginTicketGrant.CLIENT, "user", challenge);
        assertTrue(ticket.matches("[A-Za-z0-9_-]{43}"));
        verify(store).put("hopon-login-ticket:" + ticket, 60L, Map.of(
                "realm_id", "realm", "client_id", LoginTicketGrant.CLIENT,
                "user_id", "user", "code_challenge", challenge));
        assertThrows(IllegalArgumentException.class, () -> LoginTickets.create(session, "r", "c", "u", "bad"));
    }

    @Test void concurrentConsumersHaveOnlyOneWinnerAndMissingExpiredTicketsFail() throws Exception {
        var session = mock(KeycloakSession.class);
        var store = mock(SingleUseObjectProvider.class);
        when(session.singleUseObjects()).thenReturn(store);
        var values = new ConcurrentHashMap<String, Map<String, String>>();
        String ticket = "a".repeat(43);
        values.put("hopon-login-ticket:" + ticket, Map.of("user_id", "u"));
        when(store.remove(anyString())).thenAnswer(call -> values.remove(call.getArgument(0)));
        AtomicInteger winners = new AtomicInteger();
        try (var executor = Executors.newFixedThreadPool(16)) {
            var futures = new java.util.ArrayList<Future<?>>();
            for (int i = 0; i < 32; i++) futures.add(executor.submit(() -> {
                if (LoginTickets.consume(session, ticket) != null) winners.incrementAndGet();
            }));
            for (var future : futures) future.get();
        }
        assertEquals(1, winners.get());
        assertNull(LoginTickets.consume(session, ticket));
        assertNull(LoginTickets.consume(session, "b".repeat(43)));
        assertNull(LoginTickets.consume(session, "bad"));
        assertNull(LoginTickets.consume(session, null));
    }
}
