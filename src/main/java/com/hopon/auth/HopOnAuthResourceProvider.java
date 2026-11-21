package com.hopon.auth;

import org.keycloak.models.KeycloakSession;
import org.keycloak.services.resource.RealmResourceProvider;

public class HopOnAuthResourceProvider
        implements RealmResourceProvider {

    private final KeycloakSession session;

    public HopOnAuthResourceProvider(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public Object getResource() {
        return new HopOnAuthResource(session);
    }

    @Override
    public void close() {
    }
}
