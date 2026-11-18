package com.identityos.trust_service.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.*;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableWebSecurity
public class IntegrationSecurityConfig {
  @Bean JwtDecoder jwtDecoder(@Value("${integration.issuer:http://localhost:8085/realms/identity-os}") String issuer,
      @Value("${integration.jwks-uri:http://localhost:8085/realms/identity-os/protocol/openid-connect/certs}") String jwks) {
    var decoder=NimbusJwtDecoder.withJwkSetUri(jwks).build();
    decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(JwtValidators.createDefaultWithIssuer(issuer),jwt ->
      jwt.getSubject()!=null && jwt.getExpiresAt()!=null && "Bearer".equals(jwt.getClaimAsString("typ"))
        ? OAuth2TokenValidatorResult.success():OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token"))));return decoder;
  }
  @Bean SecurityFilterChain integrationSecurity(HttpSecurity http) throws Exception {
    return http.csrf(c -> c.disable()).sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
      .authorizeHttpRequests(a -> a.requestMatchers("/actuator/health","/actuator/health/**").permitAll()
        .requestMatchers("/api/v1/trust/integration/signals","/api/v1/trust/signals").hasAuthority("SCOPE_identityos:internal")
        .requestMatchers("/api/v1/trust/integration/**").hasAuthority("SCOPE_identityos:authorize")
        .anyRequest().authenticated())
      .oauth2ResourceServer(o -> o.jwt(j -> {})).build();
  }
}
