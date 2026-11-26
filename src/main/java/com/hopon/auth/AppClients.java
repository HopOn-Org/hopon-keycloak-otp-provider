package com.hopon.auth;

/** Only these mobile applications may use OTP login tickets. */
final class AppClients {
    static final String PASSENGER = "hopon-passenger-app";
    static final String DRIVER = "hopon-driver-app";

    private AppClients() { }

    static boolean supported(String clientId) {
        return PASSENGER.equals(clientId) || DRIVER.equals(clientId);
    }

    static String role(String clientId) {
        if (PASSENGER.equals(clientId)) return "PASSENGER";
        if (DRIVER.equals(clientId)) return "DRIVER";
        return null;
    }
}
 