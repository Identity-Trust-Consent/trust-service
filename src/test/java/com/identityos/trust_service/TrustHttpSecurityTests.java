package com.identityos.trust_service;

import com.identityos.trust_service.config.IntegrationSecurityConfig;
import com.identityos.trust_service.framework.*;
import com.identityos.trust_service.service.TrustScoringService;
import com.identityos.trust_service.web.*;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@WebMvcTest({TrustController.class,TrustConfigurationController.class,IntegrationTrustController.class})
@Import({IntegrationSecurityConfig.class,TrustAccess.class})
class TrustHttpSecurityTests {
  @Autowired MockMvc mvc;
  @MockitoBean JwtDecoder decoder;
  @MockitoBean TrustScoringService scores;
  @MockitoBean TrustConfigurationRepository repository;
  @MockitoBean TrustConfigurationService configurations;
  @MockitoBean TrustMasterService master;
  private Jwt jwt(String client,String role,String scope) {
    return Jwt.withTokenValue("token").header("alg","RS256").subject("subject").issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(300))
      .audience(List.of("identity-os-services")).claim("organization_id","org-a").claim("application_id","app").claim("sid","session")
      .claim("azp",client).claim("scope",scope).claim("realm_access",Map.of("roles",role.isEmpty()?List.of():List.of(role))).build();
  }
  @BeforeEach void tokens() {
    when(decoder.decode("admin")).thenReturn(jwt("frontend","ORGANISATION_ADMIN",""));
    when(decoder.decode("application-admin")).thenReturn(jwt("identityos-app","APPLICATION_SUPER_ADMIN",""));
    when(decoder.decode("user")).thenReturn(jwt("identityos-app","",""));
    when(decoder.decode("machine")).thenReturn(jwt("identityos-app-service","","identityos:internal"));
    when(decoder.decode("producer")).thenReturn(jwt("identityos-authentication-trust","","identityos:internal"));
  }
  @Test void legacyAndNewRoutesRequireAuthentication() throws Exception {
    mvc.perform(get("/api/v1/trust/master/categories")).andExpect(status().isUnauthorized());
    mvc.perform(get("/api/v1/trust/events").param("organizationId","org-a")).andExpect(status().isUnauthorized());
    mvc.perform(post("/api/v1/trust/evaluate").contentType("application/json").content("{}")).andExpect(status().isUnauthorized());
    mvc.perform(get("/api/v1/organisations/org-a/trust-configurations")).andExpect(status().isUnauthorized());
  }
  @Test void orgAdminCannotManageOtherTenantOrMasterDefaults() throws Exception {
    mvc.perform(get("/api/v1/organisations/org-b/trust-configurations").header("Authorization","Bearer admin")).andExpect(status().isForbidden());
    mvc.perform(put("/api/v1/trust/master/categories/SESSION").header("Authorization","Bearer admin").contentType("application/json").content("{}")).andExpect(status().isForbidden());
    verifyNoInteractions(master,configurations);
  }
  @Test void orgAdminCanReadOwnVersions() throws Exception {
    when(repository.list("org-a")).thenReturn(List.of());
    mvc.perform(get("/api/v1/organisations/org-a/trust-configurations").header("Authorization","Bearer admin")).andExpect(status().isOk()).andExpect(content().json("[]"));
  }
  @Test void endUserCannotEvaluateAnotherIdentityOrSession() throws Exception {
    for(String body:List.of(
        "{\"subjectType\":\"USER\",\"subjectId\":\"someone-else\",\"organizationId\":\"org-a\",\"applicationId\":\"app\",\"sessionId\":\"session\"}",
        "{\"subjectType\":\"USER\",\"subjectId\":\"subject\",\"organizationId\":\"org-a\",\"applicationId\":\"app\",\"sessionId\":\"other-session\"}"))
      mvc.perform(post("/api/v1/trust/evaluations").header("Authorization","Bearer user").contentType("application/json").content(body)).andExpect(status().isForbidden());
    verifyNoInteractions(scores);
  }
  @Test void applicationMachineCannotForgeSecurityEvidenceEvenWithInternalScope() throws Exception {
    mvc.perform(post("/api/v1/trust/signals").header("Authorization","Bearer machine").contentType("application/json")
      .content("{\"subjectType\":\"USER\",\"subjectId\":\"subject\",\"organizationId\":\"org-a\",\"applicationId\":\"app\",\"sessionId\":\"session\",\"signalType\":\"SESSION_VALID\",\"outcome\":\"SUCCESS\"}"))
      .andExpect(status().isForbidden());verifyNoInteractions(scores);
  }
  @Test void endUserWithoutSessionCannotResolveAnotherActiveSession() throws Exception {
    when(decoder.decode("no-session")).thenReturn(Jwt.withTokenValue("token").header("alg","RS256").subject("subject")
      .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(300)).claim("organization_id","org-a").claim("application_id","app").build());
    String body="{\"subjectType\":\"USER\",\"subjectId\":\"subject\",\"organizationId\":\"org-a\",\"applicationId\":\"app\",\"sessionId\":null}";
    for(String token:List.of("user","no-session")) mvc.perform(post("/api/v1/trust/evaluations")
      .header("Authorization","Bearer "+token).contentType("application/json").content(body)).andExpect(status().isForbidden());
    verifyNoInteractions(scores);
  }
  @Test void organisationAdminMayRequestSessionResolution() throws Exception {
    mvc.perform(post("/api/v1/trust/evaluations").header("Authorization","Bearer admin").contentType("application/json")
      .content("{\"subjectType\":\"USER\",\"subjectId\":\"subject\",\"organizationId\":\"org-a\",\"applicationId\":\"app\",\"sessionId\":null}"))
      .andExpect(status().isOk());
    verify(scores).evaluate(argThat(request->request.subjectId().equals("subject") && request.sessionId()==null));
  }
  @Test void applicationSuperAdminMayEvaluateOnlyItsOwnApplication() throws Exception {
    String allowed="{\"subjectType\":\"USER\",\"subjectId\":\"another-user\",\"organizationId\":\"org-a\",\"applicationId\":\"app\",\"sessionId\":null}";
    String otherApplication="{\"subjectType\":\"USER\",\"subjectId\":\"another-user\",\"organizationId\":\"org-a\",\"applicationId\":\"other-app\",\"sessionId\":null}";
    mvc.perform(post("/api/v1/trust/evaluations").header("Authorization","Bearer application-admin").contentType("application/json").content(allowed)).andExpect(status().isOk());
    mvc.perform(post("/api/v1/trust/evaluations").header("Authorization","Bearer application-admin").contentType("application/json").content(otherApplication)).andExpect(status().isForbidden());
    verify(scores).evaluate(argThat(request->request.applicationId().equals("app") && request.subjectId().equals("another-user")));
  }
  @Test void unscopedEventHistoryIsRejected() throws Exception {
    mvc.perform(get("/api/v1/trust/events").header("Authorization","Bearer admin")).andExpect(status().isBadRequest());
  }
}
