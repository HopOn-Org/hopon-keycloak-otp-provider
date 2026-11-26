package com.hopon.auth;

import jakarta.ws.rs.core.Response;
import org.keycloak.OAuthErrorException;
import org.keycloak.authentication.AuthenticationProcessor;
import org.keycloak.events.Errors;
import org.keycloak.events.EventType;
import org.keycloak.models.AuthenticatedClientSessionModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.protocol.oidc.grants.OAuth2GrantTypeBase;
import org.keycloak.services.CorsErrorResponseException;
import org.keycloak.services.Urls;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.services.managers.AuthenticationSessionManager;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.Objects;
import java.util.Set;
import org.jboss.logging.Logger;

/** Ticket proof authentication; deliberately independent of password/direct grant flows. */
public final class LoginTicketGrant extends OAuth2GrantTypeBase {
    public static final String ID = "urn:hopon:params:oauth:grant-type:login-ticket";
    static final String CLIENT = AppClients.PASSENGER;
    private static final Logger LOG = Logger.getLogger(LoginTicketGrant.class);
    enum Reason {
        CLIENT_NOT_ALLOWED, CLIENT_NOT_PUBLIC, CONSENT_REQUIRED, GRANT_DISABLED,
        LOGIN_TICKET_PARAMETER_INVALID, CODE_VERIFIER_PARAMETER_INVALID, SCOPE_INVALID,
        TICKET_UNAVAILABLE, REALM_MISMATCH, CLIENT_MISMATCH, PKCE_MISMATCH,
        USER_ID_MISSING, USER_NOT_FOUND, USER_DISABLED, PASSENGER_ROLE_NOT_CONFIGURED,
        PASSENGER_ROLE_MISSING, DRIVER_ROLE_NOT_CONFIGURED, DRIVER_ROLE_MISSING,
        REQUIRED_ACTION_VERIFY_PROFILE,
        USER_REQUIRED_ACTIONS, SESSION_REQUIRED_ACTIONS
    }

    @Override
    public Response process(Context context) {
        setContext(context);
        if (!AppClients.supported(client.getClientId())) throw clientRejected(Reason.CLIENT_NOT_ALLOWED);
        if (!client.isPublicClient()) throw clientRejected(Reason.CLIENT_NOT_PUBLIC);
        if (client.isConsentRequired()) throw clientRejected(Reason.CONSENT_REQUIRED);
        if (!"true".equals(client.getAttribute("hopon.login-ticket.enabled"))) throw clientRejected(Reason.GRANT_DISABLED);
        String ticket = required("login_ticket");
        String verifier = required("code_verifier");
        String scope = formParams.getFirst("scope");
        if (scope == null || !java.util.Arrays.asList(scope.split(" ")).contains("openid")
                || java.util.Arrays.stream(scope.split(" ")).anyMatch(s -> !Set.of("openid", "profile").contains(s))) {
            throw error(OAuthErrorException.INVALID_SCOPE, "Invalid scope", Reason.SCOPE_INVALID);
        }
        try {
            // Only whitelisted scope names reach Keycloak's scope diagnostics.
            getRequestedScopes();
        } catch (CorsErrorResponseException e) {
            throw error(OAuthErrorException.INVALID_SCOPE, "Invalid scope", Reason.SCOPE_INVALID);
        }
        // remove() is atomic and checks the store TTL. Failed proofs also burn the ticket.
        var data = LoginTickets.consume(session, ticket);
        // A miss intentionally does not distinguish nonexistent, expired and consumed.
        // Do not add a pre-read or tombstone containing ticket identifiers.
        if (data == null) throw invalidGrant(Reason.TICKET_UNAVAILABLE);
        if (!Objects.equals(data.get("realm_id"), realm.getId())) throw invalidGrant(Reason.REALM_MISMATCH);
        if (!Objects.equals(data.get("client_id"), client.getClientId())) throw invalidGrant(Reason.CLIENT_MISMATCH);
        if (!matches(verifier, data.get("code_challenge"))) throw invalidGrant(Reason.PKCE_MISMATCH);
        String userId = data.get("user_id");
        if (userId == null || userId.isBlank()) throw invalidGrant(Reason.USER_ID_MISSING);
        var user = session.users().getUserById(realm, userId);
        boolean driver = AppClients.DRIVER.equals(client.getClientId());
        var role = realm.getRole(AppClients.role(client.getClientId()));
        if (user == null) throw invalidGrant(Reason.USER_NOT_FOUND);
        if (!user.isEnabled()) throw invalidGrant(Reason.USER_DISABLED);
        if (role == null) throw invalidGrant(driver ? Reason.DRIVER_ROLE_NOT_CONFIGURED : Reason.PASSENGER_ROLE_NOT_CONFIGURED);
        if (!user.hasRole(role)) throw invalidGrant(driver ? Reason.DRIVER_ROLE_MISSING : Reason.PASSENGER_ROLE_MISSING);
        event.user(user).detail("auth_method", "hopon_login_ticket");
        var manager = new AuthenticationSessionManager(session);
        var auth = manager.createAuthenticationSession(realm, false).createAuthenticationSession(client);
        try {
            auth.setProtocol(OIDCLoginProtocol.LOGIN_PROTOCOL);
            auth.setAction(AuthenticatedClientSessionModel.Action.AUTHENTICATE.name());
            auth.setClientNote(OIDCLoginProtocol.ISSUER,
                    Urls.realmIssuer(session.getContext().getUri().getBaseUri(), realm.getName()));
            auth.setClientNote(OIDCLoginProtocol.SCOPE_PARAM, scope);
            auth.setAuthNote("auth_method", "hopon_login_ticket");
            auth.setAuthenticatedUser(user);
            var processor = new AuthenticationProcessor().setAuthenticationSession(auth)
                    .setConnection(clientConnection).setEventBuilder(event).setRealm(realm)
                    .setSession(session).setUriInfo(session.getContext().getUri()).setRequest(request);
            processor.evaluateRequiredActionTriggers();
            var userActions = user.getRequiredActionsStream().collect(java.util.stream.Collectors.toSet());
            var sessionActions = auth.getRequiredActions();
            Reason actionReason = requiredActionReason(userActions, sessionActions);
            if (actionReason != null) throw invalidGrant(actionReason);
            AuthenticationManager.setClientScopesInSession(session, auth);
            var clientSession = processor.attachSession();
            var userSession = processor.getUserSession();
            updateUserSessionFromClientAuth(userSession);
            return createTokenResponse(user, userSession, clientSession, scope, false, null);
        } finally {
            manager.removeAuthenticationSession(realm, auth, false);
        }
    }

    private String required(String name) {
        var values = formParams.get(name);
        if (values == null || values.size() != 1 || values.getFirst() == null || values.getFirst().isBlank()) {
            throw error(OAuthErrorException.INVALID_REQUEST, "Invalid request parameters",
                    "login_ticket".equals(name) ? Reason.LOGIN_TICKET_PARAMETER_INVALID : Reason.CODE_VERIFIER_PARAMETER_INVALID);
        }
        return values.getFirst();
    }

    static boolean matches(String verifier, String challenge) {
        if (verifier == null || !verifier.matches("[A-Za-z0-9._~-]{43,128}")
                || !LoginTickets.validChallenge(challenge)) return false;
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return MessageDigest.isEqual(Base64.getUrlEncoder().withoutPadding().encode(digest),
                    challenge.getBytes(StandardCharsets.US_ASCII));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private CorsErrorResponseException clientRejected(Reason reason) {
        return error(OAuthErrorException.UNAUTHORIZED_CLIENT, "Client is not enabled for login tickets", reason);
    }

    static Reason requiredActionReason(Set<String> userActions, Set<String> sessionActions) {
        if (userActions.contains("VERIFY_PROFILE") || sessionActions.contains("VERIFY_PROFILE"))
            return Reason.REQUIRED_ACTION_VERIFY_PROFILE;
        if (!userActions.isEmpty()) return Reason.USER_REQUIRED_ACTIONS;
        if (!sessionActions.isEmpty()) return Reason.SESSION_REQUIRED_ACTIONS;
        return null;
    }

    private CorsErrorResponseException invalidGrant(Reason reason) {
        return error(OAuthErrorException.INVALID_GRANT, "Invalid or expired login ticket", reason);
    }

    private CorsErrorResponseException error(String code, String description, Reason reason) {
        // Only a closed enum enters diagnostics. Never log request values, store data,
        // action names supplied by providers, exception messages, or credentials.
        LOG.warnf("HOPON_LOGIN_TICKET_REJECTED reason=%s", reason.name());
        event.detail("hopon_ticket_reason", reason.name());
        event.error(Errors.INVALID_REQUEST);
        return new CorsErrorResponseException(cors, code, description, Response.Status.BAD_REQUEST);
    }

    @Override public EventType getEventType() { return EventType.LOGIN; }
    @Override public Set<String> getTokenParameterNames() { return Set.of("login_ticket", "code_verifier"); }
}
