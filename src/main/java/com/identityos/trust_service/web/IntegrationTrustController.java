package com.identityos.trust_service.web;

import com.identityos.trust_service.dto.*;
import com.identityos.trust_service.framework.TrustAccess;
import com.identityos.trust_service.service.TrustScoringService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.util.Map;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/trust/integration")
public class IntegrationTrustController {
  public record Input(@NotBlank @Size(max=255) String subjectId,@NotBlank @Size(max=128) String sessionId) {}
  private final TrustScoringService service;
  private final TrustAccess access;
  public IntegrationTrustController(TrustScoringService service,TrustAccess access) { this.service=service;this.access=access; }
  @PostMapping("/evaluate") public Object evaluate(@AuthenticationPrincipal Jwt caller,@Valid @RequestBody Input request) {
    access.integration(caller);
    return service.evaluateIntegration(new TrustEvaluationRequest("USER",request.subjectId(),caller.getClaimAsString("organization_id"),
      caller.getClaimAsString("application_id"),request.sessionId(),Map.of()));
  }
  @PostMapping("/signals") public Object signal(@AuthenticationPrincipal Jwt caller,@Valid @RequestBody TrustSignalRequest request) {
    access.internal(caller,request.organizationId(),request.applicationId());return service.recordSignal(request,caller.getClaimAsString("azp"));
  }
}
