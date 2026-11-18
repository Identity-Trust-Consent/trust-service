package com.identityos.trust_service.service;

import java.util.Map;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("trust.evidence")
public record EvidenceSettings(Keycloak keycloak, Map<String,Provider> providers) {
  public record Keycloak(boolean enabled,String url,String realm,String clientId,String clientSecret,String hostedClientId) {}
  public record Provider(String url,String token) {}
}
