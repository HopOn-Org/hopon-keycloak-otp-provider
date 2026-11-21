package com.hopon.auth;

import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

import java.util.List;

public class PhoneOTPAuthenticatorFactory
        implements AuthenticatorFactory {

    public static final String ID = "hopon-phone-otp";

    private static final PhoneOTPAuthenticator INSTANCE =
            new PhoneOTPAuthenticator();

    private static final AuthenticationExecutionModel.Requirement[]
            REQUIREMENTS = {
            AuthenticationExecutionModel.Requirement.REQUIRED,
            AuthenticationExecutionModel.Requirement.DISABLED
    };

    @Override
    public Authenticator create(KeycloakSession session) {
        return INSTANCE;
    }

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public String getDisplayType() {
        return "HopOn Phone OTP Authentication";
    }

    @Override
    public String getHelpText() {
        return "Completes authentication using a verified, "
                + "single-use HopOn login ticket bound to OIDC PKCE.";
    }

    @Override
    public String getReferenceCategory() {
        return "hopon-phone-otp";
    }

    @Override
    public boolean isConfigurable() {
        return false;
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public AuthenticationExecutionModel.Requirement[]
    getRequirementChoices() {
        return REQUIREMENTS;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return List.of();
    }

    @Override
    public void init(Config.Scope config) {
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }
}
