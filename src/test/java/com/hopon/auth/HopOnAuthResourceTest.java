package com.hopon.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.models.*;
import org.mockito.ArgumentCaptor;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class HopOnAuthResourceTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String CHALLENGE = "a".repeat(43);
    KeycloakSession session;
    SingleUseObjectProvider store;
    IdentityServiceClient identity;
    HopOnAuthResource resource;
    ClientModel model;

    @BeforeEach void setup() {
        session = mock(KeycloakSession.class, RETURNS_DEEP_STUBS);
        store = mock(SingleUseObjectProvider.class);
        identity = mock(IdentityServiceClient.class);
        model = mock(ClientModel.class);
        when(session.getContext().getRealm().getId()).thenReturn("realm");
        when(session.singleUseObjects()).thenReturn(store);
        when(session.clients().getClientByClientId(any(RealmModel.class), anyString())).thenReturn(model);
        when(model.isEnabled()).thenReturn(true);
        when(model.isPublicClient()).thenReturn(true);
        resource = new HopOnAuthResource(session, identity);
    }

    @Test void otpRequestsSelectDriverAndKeepPassengerDefault() throws Exception {
        when(identity.requestOTP(any())).thenReturn(JSON.readTree("{\"otp_session_id\":\"fixture\"}"));
        assertEquals(200, resource.requestOTP("{\"phone_number\":\"+94771234567\",\"client_id\":\"hopon-driver-app\"}").getStatus());
        assertEquals(200, resource.requestOTP("{\"phone_number\":\"+94771234567\"}").getStatus());
        var bodies = ArgumentCaptor.forClass(JsonNode.class);
        verify(identity, times(2)).requestOTP(bodies.capture());
        assertEquals(AppClients.DRIVER, bodies.getAllValues().get(0).path("client_id").asText());
        assertEquals(AppClients.PASSENGER, bodies.getAllValues().get(1).path("client_id").asText());
    }

    @Test void existingDriverTicketIsBoundToDriverClientAndPkce() throws Exception {
        when(identity.verifyOTP(any())).thenReturn(JSON.readTree("{\"status\":\"EXISTING\",\"keycloak_user_id\":\"driver-user\"}"));
        Response response = resource.verifyOTP("{\"otp_session_id\":\"fixture\",\"otp_code\":\"123456\",\"client_id\":\"hopon-driver-app\",\"code_challenge\":\"" + CHALLENGE + "\"}");
        assertEquals(200, response.getStatus());
        assertEquals("no-store", response.getHeaderString("Cache-Control"));
        assertNotNull(JSON.readTree(response.getEntity().toString()).get("login_ticket"));
        verify(store).put(anyString(), eq(60L), argThat(data -> AppClients.DRIVER.equals(data.get("client_id"))
                && "driver-user".equals(data.get("user_id")) && CHALLENGE.equals(data.get("code_challenge"))));
    }

    @Test void newDriverGetsProofWithoutPrematureTicket() throws Exception {
        when(identity.verifyOTP(any())).thenReturn(JSON.readTree("{\"status\":\"NEW\",\"registration_proof\":\"test-proof\"}"));
        Response response = resource.verifyOTP("{\"otp_session_id\":\"fixture\",\"otp_code\":\"123456\",\"client_id\":\"hopon-driver-app\",\"code_challenge\":\"" + CHALLENGE + "\"}");
        assertEquals(200, response.getStatus());
        assertEquals("test-proof", JSON.readTree(response.getEntity().toString()).path("registration_proof").asText());
        verifyNoInteractions(store);
    }

    @Test void driverRegistrationCallsDriverEndpointAndMintsCorrectTicket() throws Exception {
        when(identity.registerDriver(any())).thenReturn(JSON.readTree("{\"keycloak_user_id\":\"driver-user\"}"));
        Response response = resource.registerDriver(registration(null));
        assertEquals(200, response.getStatus());
        var body = ArgumentCaptor.forClass(JsonNode.class);
        verify(identity).registerDriver(body.capture());
        assertEquals(AppClients.DRIVER, body.getValue().path("client_id").asText());
        assertEquals("test-proof", body.getValue().path("registration_proof").asText());
        verify(identity, never()).registerPassenger(any());
        verify(store).put(anyString(), eq(60L), argThat(data -> AppClients.DRIVER.equals(data.get("client_id"))));
    }

    @Test void passengerRegistrationRemainsPassengerBound() throws Exception {
        when(identity.registerPassenger(any())).thenReturn(JSON.readTree("{\"keycloak_user_id\":\"passenger-user\"}"));
        assertEquals(200, resource.registerPassenger(registration(null)).getStatus());
        verify(identity).registerPassenger(argThat(body -> AppClients.PASSENGER.equals(body.path("client_id").asText())));
        verify(store).put(anyString(), eq(60L), argThat(data -> AppClients.PASSENGER.equals(data.get("client_id"))));
    }

    @Test void registrationRouteRejectsAnotherAppBeforeCallingBackend() {
        assertEquals(400, resource.registerPassenger(registration(AppClients.DRIVER)).getStatus());
        assertEquals(400, resource.registerDriver(registration(AppClients.PASSENGER)).getStatus());
        verifyNoInteractions(identity, store);
    }

    @Test void unknownDisabledAndConfidentialClientsCannotRequestOtp() {
        assertEquals(400, resource.requestOTP("{\"phone_number\":\"+94771234567\",\"client_id\":\"other\"}").getStatus());
        when(model.isEnabled()).thenReturn(false);
        assertEquals(400, resource.requestOTP("{\"phone_number\":\"+94771234567\",\"client_id\":\"hopon-driver-app\"}").getStatus());
        when(model.isEnabled()).thenReturn(true); when(model.isPublicClient()).thenReturn(false);
        assertEquals(400, resource.requestOTP("{\"phone_number\":\"+94771234567\"}").getStatus());
        verifyNoInteractions(identity, store);
    }

    @Test void backendFailureDoesNotMintTicketOrExposeSensitiveDetails() throws Exception {
        when(identity.registerDriver(any())).thenThrow(new RuntimeException("private-token-value"));
        Response response = resource.registerDriver(registration(AppClients.DRIVER));
        assertEquals(503, response.getStatus());
        assertFalse(response.getEntity().toString().contains("private-token-value"));
        verifyNoInteractions(store);
    }

    private String registration(String client) {
        var body = JSON.createObjectNode().put("registration_proof", "test-proof").put("first_name", "Test")
                .put("last_name", "User").put("code_challenge", CHALLENGE);
        if (client != null) body.put("client_id", client);
        return body.toString();
    }
}
