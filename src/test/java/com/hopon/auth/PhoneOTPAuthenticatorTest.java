package com.hopon.auth;

import org.junit.jupiter.api.Test;
import org.keycloak.OAuth2Constants;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.models.*;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import java.util.Map;
import static org.mockito.Mockito.*;

class PhoneOTPAuthenticatorTest {
    @Test void passengerAndDriverTicketsUseTheirRespectiveRoles() {
        for (String client : new String[]{AppClients.PASSENGER, AppClients.DRIVER}) {
            var fixture = new Fixture(client, client, true);
            new PhoneOTPAuthenticator().authenticate(fixture.context);
            verify(fixture.context).setUser(fixture.user);
            verify(fixture.context).success();
            verify(fixture.context, never()).failure(any());
            verify(fixture.context.getRealm()).getRole(AppClients.role(client));
        }
    }

    @Test void crossClientTicketCannotAuthenticateAndIsConsumed() {
        var fixture = new Fixture(AppClients.DRIVER, AppClients.PASSENGER, true);
        new PhoneOTPAuthenticator().authenticate(fixture.context);
        verify(fixture.context).failure(AuthenticationFlowError.INVALID_CREDENTIALS);
        verify(fixture.context, never()).success();
        verify(fixture.store).remove(anyString());
    }

    @Test void driverNeedsDriverRoleNotJustPassengerRole() {
        var fixture = new Fixture(AppClients.DRIVER, AppClients.DRIVER, false);
        new PhoneOTPAuthenticator().authenticate(fixture.context);
        verify(fixture.context).failure(AuthenticationFlowError.INVALID_CREDENTIALS);
        verify(fixture.context, never()).success();
    }

    static class Fixture {
        final AuthenticationFlowContext context = mock(AuthenticationFlowContext.class, RETURNS_DEEP_STUBS);
        final SingleUseObjectProvider store = mock(SingleUseObjectProvider.class);
        final UserModel user = mock(UserModel.class);
        Fixture(String client, String ticketClient, boolean hasRole) {
            when(context.getAuthenticationSession().getClient().getClientId()).thenReturn(client);
            when(context.getAuthenticationSession().getClientNote(OIDCLoginProtocol.LOGIN_HINT_PARAM)).thenReturn("hopon:" + "a".repeat(43));
            when(context.getAuthenticationSession().getClientNote(OAuth2Constants.CODE_CHALLENGE)).thenReturn("b".repeat(43));
            when(context.getAuthenticationSession().getClientNote(OAuth2Constants.CODE_CHALLENGE_METHOD)).thenReturn("S256");
            when(context.getRealm().getId()).thenReturn("realm");
            when(context.getSession().singleUseObjects()).thenReturn(store);
            when(store.remove(anyString())).thenReturn(Map.of("realm_id", "realm", "client_id", ticketClient,
                    "user_id", "user", "code_challenge", "b".repeat(43)));
            when(context.getSession().users().getUserById(context.getRealm(), "user")).thenReturn(user);
            when(user.isEnabled()).thenReturn(true);
            var role = mock(RoleModel.class);
            when(context.getRealm().getRole(AppClients.role(client))).thenReturn(role);
            when(user.hasRole(role)).thenReturn(hasRole);
        }
    }
}
