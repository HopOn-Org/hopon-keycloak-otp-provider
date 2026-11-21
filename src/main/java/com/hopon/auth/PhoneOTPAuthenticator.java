package com.hopon.auth;

import org.keycloak.OAuth2Constants;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RoleModel;
import org.keycloak.models.UserModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.sessions.AuthenticationSessionModel;

import java.util.Map;
import java.util.Objects;

public class PhoneOTPAuthenticator implements Authenticator {

    private static final String PASSENGER_CLIENT = "hopon-passenger-app";
    private static final String PASSENGER_ROLE = "PASSENGER";
    private static final String TICKET_PREFIX = "hopon:";

    @Override
    public void authenticate(AuthenticationFlowContext context) {

        AuthenticationSessionModel authSession =
                context.getAuthenticationSession();

        if (!PASSENGER_CLIENT.equals(
                authSession.getClient().getClientId())) {
            reject(context);
            return;
        }

        String loginHint = authSession.getClientNote(
                OIDCLoginProtocol.LOGIN_HINT_PARAM
        );

        String codeChallenge = authSession.getClientNote(
                OAuth2Constants.CODE_CHALLENGE
        );

        String challengeMethod = authSession.getClientNote(
                OAuth2Constants.CODE_CHALLENGE_METHOD
        );

        if (loginHint == null
                || !loginHint.startsWith(TICKET_PREFIX)
                || !LoginTickets.validChallenge(codeChallenge)
                || !"S256".equals(challengeMethod)) {
            reject(context);
            return;
        }

        String ticket = loginHint.substring(TICKET_PREFIX.length());

        // Atomically consume ticket: it cannot be used twice.
        Map<String, String> data = LoginTickets.consume(
                context.getSession(),
                ticket
        );

        if (data == null) {
            reject(context);
            return;
        }

        if (!Objects.equals(
                data.get("realm_id"),
                context.getRealm().getId())
                || !Objects.equals(
                data.get("client_id"),
                PASSENGER_CLIENT)
                || !Objects.equals(
                data.get("code_challenge"),
                codeChallenge)) {

            reject(context);
            return;
        }

        String userId = data.get("user_id");

        if (userId == null || userId.isBlank()) {
            reject(context);
            return;
        }

        UserModel user = context.getSession()
                .users()
                .getUserById(context.getRealm(), userId);

        if (user == null || !user.isEnabled()) {
            reject(context);
            return;
        }

        RoleModel passengerRole = context.getRealm()
                .getRole(PASSENGER_ROLE);

        if (passengerRole == null
                || !user.hasRole(passengerRole)) {
            reject(context);
            return;
        }

        // Keycloak now knows which user was authenticated.
        context.setUser(user);

        // Complete this authentication execution.
        context.success();
    }

    private void reject(AuthenticationFlowContext context) {
        context.failure(AuthenticationFlowError.INVALID_CREDENTIALS);
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        // No form submission is used in this API-first design.
        reject(context);
    }

    @Override
    public boolean requiresUser() {
        return false;
    }

    @Override
    public boolean configuredFor(
            KeycloakSession session,
            RealmModel realm,
            UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(
            KeycloakSession session,
            RealmModel realm,
            UserModel user) {
    }

    @Override
    public boolean areRequiredActionsEnabled(
            KeycloakSession session,
            RealmModel realm) {
        return false;
    }

    @Override
    public void close() {
    }
}
