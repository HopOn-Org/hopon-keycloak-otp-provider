package com.hopon.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import org.keycloak.models.KeycloakSession;

@Path("/")
@Consumes(MediaType.APPLICATION_JSON)
@Produces(MediaType.APPLICATION_JSON)
public class HopOnAuthResource {

    private static final ObjectMapper JSON = new ObjectMapper();

    private final KeycloakSession session;
    private final IdentityServiceClient identityClient;

    public HopOnAuthResource(KeycloakSession session) {
        this(session, null);
    }

    HopOnAuthResource(KeycloakSession session, IdentityServiceClient identityClient) {
        this.session = session;
        this.identityClient = identityClient;
    }

    @POST
    @Path("otp/request")
    public Response requestOTP(String raw) {
        try {
            JsonNode body = parse(raw);

            String clientId = client(body, AppClients.PASSENGER);

            String phone = required(body, "phone_number");

            ObjectNode request = JSON.createObjectNode();
            request.put("phone_number", phone);
            request.put("client_id", clientId);

            JsonNode result = identity().requestOTP(request);

            return ok(result);
        } catch (Exception e) {
            return failure(e);
        }
    }

    @POST
    @Path("otp/verify")
    public Response verifyOTP(String raw) {
        try {
            JsonNode body = parse(raw);
            String clientId = client(body, AppClients.PASSENGER);

            String sessionId = required(body, "otp_session_id");
            String code = required(body, "otp_code");
            String challenge = required(body, "code_challenge");

            if (!LoginTickets.validChallenge(challenge)) {
                return error(400, "invalid_pkce_challenge");
            }

            ObjectNode request = JSON.createObjectNode();
            request.put("otp_session_id", sessionId);
            request.put("otp_code", code);
            request.put("client_id", clientId);

            JsonNode result = identity().verifyOTP(request);

            String status = required(result, "status");

            if ("EXISTING".equals(status)) {
                String userId = required(result, "keycloak_user_id");

                String ticket = LoginTickets.create(
                        session,
                        session.getContext().getRealm().getId(),
                        clientId,
                        userId,
                        challenge
                );

                ObjectNode output = JSON.createObjectNode();
                output.put("status", "EXISTING");
                output.put("login_ticket", ticket);
                output.put("expires_in", 60);

                return ok(output);
            }

            if ("NEW".equals(status)) {
                String proof = required(result, "registration_proof");

                ObjectNode output = JSON.createObjectNode();
                output.put("status", "NEW");
                output.put("registration_proof", proof);

                return ok(output);
            }

            return error(502, "invalid_identity_response");

        } catch (Exception e) {
            return failure(e);
        }
    }

    @POST
    @Path("passenger/register")
    public Response registerPassenger(String raw) {
        return register(raw, AppClients.PASSENGER);
    }

    @POST
    @Path("driver/register")
    public Response registerDriver(String raw) {
        return register(raw, AppClients.DRIVER);
    }

    private Response register(String raw, String expectedClient) {
        try {
            JsonNode body = parse(raw);
            String clientId = client(body, expectedClient);
            if (!expectedClient.equals(clientId)) {
                throw new IllegalArgumentException("Registration client mismatch");
            }

            String proof = required(body, "registration_proof");
            String firstName = required(body, "first_name");
            String lastName = required(body, "last_name");
            String challenge = required(body, "code_challenge");

            if (!LoginTickets.validChallenge(challenge)) {
                return error(400, "invalid_pkce_challenge");
            }

            ObjectNode request = JSON.createObjectNode();
            request.put("registration_proof", proof);
            request.put("first_name", firstName);
            request.put("last_name", lastName);
            request.put("client_id", clientId);

            if (body.hasNonNull("email")) {
                if (!body.get("email").isTextual()) {
                    throw new IllegalArgumentException("Invalid email");
                }
                request.put("email", body.get("email").asText());
            }

            JsonNode result = AppClients.DRIVER.equals(clientId)
                    ? identity().registerDriver(request) : identity().registerPassenger(request);
            String userId = required(result, "keycloak_user_id");

            String ticket = LoginTickets.create(
                    session,
                    session.getContext().getRealm().getId(),
                    clientId,
                    userId,
                    challenge
            );

            ObjectNode output = JSON.createObjectNode();
            output.put("status", "REGISTERED");
            output.put("login_ticket", ticket);
            output.put("expires_in", 60);

            return ok(output);

        } catch (Exception e) {
            return failure(e);
        }
    }

    private IdentityServiceClient identity() {
        return identityClient == null ? new IdentityServiceClient() : identityClient;
    }

    private String client(JsonNode body, String fallback) {
        String clientId = body.has("client_id") ? required(body, "client_id") : fallback;
        if (!AppClients.supported(clientId)) {
            throw new IllegalArgumentException("Unsupported application client");
        }
        var model = session.clients().getClientByClientId(session.getContext().getRealm(), clientId);
        if (model == null || !model.isEnabled() || !model.isPublicClient()) {
            throw new IllegalArgumentException("Application client unavailable");
        }
        return clientId;
    }

    private JsonNode parse(String raw) throws Exception {
        if (raw == null || raw.length() > 16384) {
            throw new IllegalArgumentException("Invalid request body");
        }

        JsonNode node = JSON.readTree(raw);

        if (node == null || !node.isObject()) {
            throw new IllegalArgumentException("Expected JSON object");
        }

        return node;
    }

    private String required(JsonNode node, String field) {
        JsonNode value = node.get(field);

        if (value == null || !value.isTextual()
                || value.asText().isBlank()
                || value.asText().length() > 2048) {
            throw new IllegalArgumentException("Invalid field: " + field);
        }

        return value.asText();
    }

    private Response ok(JsonNode body) {
        return Response.ok(body.toString())
                .type(MediaType.APPLICATION_JSON)
                .header("Cache-Control", "no-store")
                .header("Pragma", "no-cache")
                .build();
    }

    private Response error(int status, String code) {
        ObjectNode body = JSON.createObjectNode();
        body.put("error", code);

        return Response.status(status)
                .entity(body.toString())
                .type(MediaType.APPLICATION_JSON)
                .header("Cache-Control", "no-store")
                .build();
    }

    private Response failure(Exception e) {
        if (e instanceof IllegalArgumentException) {
            return error(400, "invalid_request");
        }

        if (e instanceof IdentityServiceClient.IdentityException ex) {
            int status = ex.status();

            if (status == 400 || status == 401 || status == 403
                    || status == 409 || status == 429) {
                return error(status, "identity_request_rejected");
            }

            return error(503, "identity_service_unavailable");
        }

        return error(503, "authentication_temporarily_unavailable");
    }
}
