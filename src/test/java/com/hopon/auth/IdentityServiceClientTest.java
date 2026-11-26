package com.hopon.auth;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class IdentityServiceClientTest {
    @Test @SuppressWarnings("unchecked") void routesAndTimeoutsMatchGoServiceDeadlines() throws Exception {
        var http = mock(HttpClient.class);
        HttpResponse<String> response = mock(HttpResponse.class);
        when(response.statusCode()).thenReturn(200);
        when(response.body()).thenReturn("{}");
        when(http.send(any(HttpRequest.class), org.mockito.ArgumentMatchers.<HttpResponse.BodyHandler<String>>any())).thenReturn(response);
        var client = new IdentityServiceClient("http://identity.example", "test-secret", http);
        var body = new ObjectMapper().createObjectNode();
        client.requestOTP(body); client.verifyOTP(body); client.registerPassenger(body); client.registerDriver(body);
        var requests = ArgumentCaptor.forClass(HttpRequest.class);
        verify(http, times(4)).send(requests.capture(), org.mockito.ArgumentMatchers.<HttpResponse.BodyHandler<String>>any());
        String[] paths = {"/internal/auth/otp/request", "/internal/auth/otp/verify", "/internal/auth/passenger/register", "/internal/auth/driver/register"};
        for (int i = 0; i < 4; i++) {
            var request = requests.getAllValues().get(i);
            assertEquals(paths[i], request.uri().getPath());
            assertEquals(Duration.ofSeconds(i < 2 ? 20 : 30), request.timeout().orElseThrow());
            assertEquals("POST", request.method());
            assertEquals("test-secret", request.headers().firstValue("X-HopOn-Internal-Token").orElseThrow());
        }
    }
}
