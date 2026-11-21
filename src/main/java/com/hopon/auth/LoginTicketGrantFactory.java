package com.hopon.auth;

import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.protocol.oidc.grants.OAuth2GrantType;
import org.keycloak.protocol.oidc.grants.OAuth2GrantTypeFactory;

public final class LoginTicketGrantFactory implements OAuth2GrantTypeFactory {
    @Override public OAuth2GrantType create(KeycloakSession session) { return new LoginTicketGrant(); }
    @Override public String getId() { return LoginTicketGrant.ID; }
    @Override public String getShortcut() { return "hopon-login-ticket"; }
    @Override public void init(Config.Scope config) { }
    @Override public void postInit(KeycloakSessionFactory factory) { }
    @Override public void close() { }
}
