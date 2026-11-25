package com.identityos.trust_service.service;

import java.util.Map;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.ConstructorBinding;

@ConfigurationProperties("trust.evidence")
public record EvidenceSettings(Keycloak keycloak, Map<String,Provider> providers) {
  public record Keycloak(boolean enabled,String url,String realm,String clientId,String clientSecret,String hostedClientId,
      int maximumConcurrentSessions,long minimumAccountAgeSeconds,long maximumSessionAgeSeconds,
      long maximumSessionInactivitySeconds) {
    @ConstructorBinding
    public Keycloak {}
    /** Keeps existing programmatic/test configuration source-compatible. */
    public Keycloak(boolean enabled,String url,String realm,String clientId,String clientSecret,String hostedClientId) {
      this(enabled,url,realm,clientId,clientSecret,hostedClientId,3,86400,28800,900);
    }
  }
  public record Provider(String url,String token) {}
}
