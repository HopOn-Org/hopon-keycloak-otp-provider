package com.hopon.auth;

import jakarta.ws.rs.core.MultivaluedHashMap;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.*;
import org.keycloak.protocol.oidc.OIDCAdvancedConfigWrapper;
import org.keycloak.protocol.oidc.TokenManager;
import org.keycloak.protocol.oidc.grants.OAuth2GrantType;
import org.keycloak.services.CorsErrorResponseException;
import org.keycloak.services.cors.Cors;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class LoginTicketGrantTest {
    KeycloakSession session;
    ClientModel client;
    RealmModel realm;
    SingleUseObjectProvider store;
    MultivaluedHashMap<String, String> form;
    Map<String, String> ticket;
    EventBuilder event;
    static final String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    static final String CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    @BeforeEach void setup() {
        session = mock(KeycloakSession.class, RETURNS_DEEP_STUBS);
        client = mock(ClientModel.class);
        realm = mock(RealmModel.class);
        store = mock(SingleUseObjectProvider.class);
        event = mock(EventBuilder.class, RETURNS_SELF);
        when(session.getContext().getClient()).thenReturn(client);
        when(session.getContext().getRealm()).thenReturn(realm);
        when(session.singleUseObjects()).thenReturn(store);
        doReturn(mock(org.keycloak.protocol.LoginProtocol.class, RETURNS_SELF)).when(session)
                .getProvider(eq(org.keycloak.protocol.LoginProtocol.class), anyString());
        when(client.getClientId()).thenReturn(LoginTicketGrant.CLIENT);
        when(client.isPublicClient()).thenReturn(true);
        when(client.getAttribute("hopon.login-ticket.enabled")).thenReturn("true");
        when(realm.getId()).thenReturn("realm");
        form = new MultivaluedHashMap<>();
        form.putSingle("grant_type", LoginTicketGrant.ID);
        form.putSingle("login_ticket", "a".repeat(43));
        form.putSingle("code_verifier", VERIFIER);
        form.putSingle("scope", "openid profile");
        ticket = new HashMap<>(Map.of("realm_id", "realm", "client_id", LoginTicketGrant.CLIENT,
                "user_id", "user", "code_challenge", CHALLENGE));
        when(store.remove(anyString())).thenAnswer(call -> ticket);
    }

    CorsErrorResponseException rejected() {
        CorsErrorResponseException failure;
        try (var scope = mockStatic(TokenManager.class)) {
            scope.when(() -> TokenManager.isValidScope(session, form.getFirst("scope"), client)).thenReturn(true);
            var context = new OAuth2GrantType.Context(session, OIDCAdvancedConfigWrapper.fromClientModel(client),
                    Map.of(), form, event, mock(Cors.class), null);
            failure = assertThrows(CorsErrorResponseException.class, () -> new LoginTicketGrant().process(context));
        }
        verify(session, never()).authenticationSessions();
        return failure;
    }

    @Test void missingDuplicateAndBlankProofsFailBeforeConsuming() {
        form.remove("login_ticket"); rejected(); verifyNoInteractions(store);
        form.putSingle("login_ticket", "a".repeat(43)); form.add("code_verifier", VERIFIER);
        rejected(); verifyNoInteractions(store);
    }
    @Test void wrongClientOrDisabledGrantCannotConsumeTickets() {
        when(client.getClientId()).thenReturn("other"); rejected(); verifyNoInteractions(store);
        when(client.getClientId()).thenReturn(LoginTicketGrant.CLIENT);
        when(client.getAttribute("hopon.login-ticket.enabled")).thenReturn(null); rejected(); verifyNoInteractions(store);
    }
    @Test void confidentialAndConsentClientsAreRejected() {
        when(client.isPublicClient()).thenReturn(false); rejected(); verifyNoInteractions(store);
        when(client.isPublicClient()).thenReturn(true); when(client.isConsentRequired()).thenReturn(true);
        rejected(); verifyNoInteractions(store);
    }
    @Test void missingExpiredAndReplayedTicketCannotCreateSessions() { ticket = null; rejected(); }
    @Test void realmAndClientBindingsAreMandatory() {
        ticket.put("realm_id", "other"); rejected();
        ticket.put("realm_id", "realm"); ticket.put("client_id", "other"); rejected();
    }
    @Test void wrongPkceBurnsTheTicketWithoutCreatingSession() {
        form.putSingle("code_verifier", "x".repeat(43)); rejected();
        verify(store).remove("hopon-login-ticket:" + "a".repeat(43));
    }
    @Test void deletedDisabledAndNonPassengerUsersCannotCreateSessions() {
        when(session.users().getUserById(realm, "user")).thenReturn(null); rejected();
        var user = mock(UserModel.class);
        when(session.users().getUserById(realm, "user")).thenReturn(user); rejected();
        when(user.isEnabled()).thenReturn(true); rejected();
        var role = mock(RoleModel.class); when(realm.getRole("PASSENGER")).thenReturn(role); rejected();
    }
    @Test void offlineAndUnknownScopesAreRejectedWithoutConsuming() {
        form.putSingle("scope", "openid offline_access"); rejected(); verifyNoInteractions(store);
        form.putSingle("scope", "profile"); rejected(); verifyNoInteractions(store);
    }

    @Test void diagnosticsUseClosedReasonCodesWhilePublicGrantErrorsStayIdentical() {
        ticket.put("realm_id", "other");
        assertEquals("Invalid or expired login ticket", rejected().getErrorDescription());
        verify(event).detail("hopon_ticket_reason", "REALM_MISMATCH");
        ticket.put("realm_id", "realm"); ticket.put("client_id", "other");
        assertEquals("Invalid or expired login ticket", rejected().getErrorDescription());
        verify(event).detail("hopon_ticket_reason", "CLIENT_MISMATCH");
        ticket.put("client_id", LoginTicketGrant.CLIENT); form.putSingle("code_verifier", "x".repeat(43));
        assertEquals("Invalid or expired login ticket", rejected().getErrorDescription());
        verify(event).detail("hopon_ticket_reason", "PKCE_MISMATCH");
        ticket = null;
        assertEquals("Invalid or expired login ticket", rejected().getErrorDescription());
        verify(event).detail("hopon_ticket_reason", "TICKET_UNAVAILABLE");
    }

    @Test void triggeredAndAssignedRequiredActionsRemainBlocking() {
        assertEquals(LoginTicketGrant.Reason.REQUIRED_ACTION_VERIFY_PROFILE,
                LoginTicketGrant.requiredActionReason(Set.of(), Set.of("VERIFY_PROFILE")));
        assertEquals(LoginTicketGrant.Reason.REQUIRED_ACTION_VERIFY_PROFILE,
                LoginTicketGrant.requiredActionReason(Set.of("VERIFY_PROFILE"), Set.of()));
        assertEquals(LoginTicketGrant.Reason.USER_REQUIRED_ACTIONS,
                LoginTicketGrant.requiredActionReason(Set.of("VERIFY_EMAIL"), Set.of()));
        assertEquals(LoginTicketGrant.Reason.SESSION_REQUIRED_ACTIONS,
                LoginTicketGrant.requiredActionReason(Set.of(), Set.of("UPDATE_PASSWORD")));
        assertNull(LoginTicketGrant.requiredActionReason(Set.of(), Set.of()));
    }

    @Test void driverAndPassengerTicketsCannotBeExchangedAcrossClients() {
        when(client.getClientId()).thenReturn(AppClients.DRIVER);
        rejected();
        verify(event).detail("hopon_ticket_reason", "CLIENT_MISMATCH");
        when(client.getClientId()).thenReturn(AppClients.PASSENGER);
        ticket.put("client_id", AppClients.DRIVER);
        rejected();
    }

    @Test void driverRoleFailuresHaveSafeDiagnostics() {
        when(client.getClientId()).thenReturn(AppClients.DRIVER);
        ticket.put("client_id", AppClients.DRIVER);
        var user = mock(UserModel.class);
        when(session.users().getUserById(realm, "user")).thenReturn(user);
        when(user.isEnabled()).thenReturn(true);
        assertEquals("Invalid or expired login ticket", rejected().getErrorDescription());
        verify(event).detail("hopon_ticket_reason", "DRIVER_ROLE_NOT_CONFIGURED");
        when(realm.getRole("DRIVER")).thenReturn(mock(RoleModel.class));
        rejected();
        verify(event).detail("hopon_ticket_reason", "DRIVER_ROLE_MISSING");
    }
}
