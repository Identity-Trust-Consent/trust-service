package com.identityos.trust_service.web;

import com.identityos.trust_service.dto.*;
import com.identityos.trust_service.framework.*;
import com.identityos.trust_service.service.TrustScoringService;
import jakarta.validation.Valid;
import java.util.*;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/trust")
public class TrustController {
  private final TrustScoringService service;
  private final TrustAccess access;
  private final TrustConfigurationRepository repository;
  public TrustController(TrustScoringService service,TrustAccess access,TrustConfigurationRepository repository) {
    this.service=service;this.access=access;this.repository=repository;
  }
  @PostMapping("/signals") public Object signal(@AuthenticationPrincipal Jwt jwt,@Valid @RequestBody TrustSignalRequest request) {
    access.internal(jwt,request.organizationId(),request.applicationId());
    return service.recordSignal(request,jwt.getClaimAsString("azp"));
  }
  @PostMapping({"/evaluate","/evaluations"}) public Object evaluate(@AuthenticationPrincipal Jwt jwt,@Valid @RequestBody TrustEvaluationRequest request) {
    access.subject(jwt,request.organizationId(),request.applicationId(),request.subjectId());
    if(!access.platform(jwt) && !access.roles(jwt).contains("ORGANISATION_ADMIN")
        && !access.applicationAdmin(jwt,request.organizationId(),request.applicationId())
        && (jwt.getClaimAsString("sid")==null || jwt.getClaimAsString("sid").isBlank()
          || !Objects.equals(request.sessionId(),jwt.getClaimAsString("sid")))) TrustAccess.denied();
    return service.evaluate(request);
  }
  @GetMapping("/users/{subject}") public Object latest(@AuthenticationPrincipal Jwt jwt,@PathVariable String subject,
      @RequestParam String organizationId,@RequestParam String applicationId) {
    access.subject(jwt,organizationId,applicationId,subject);return service.latest(organizationId,applicationId,subject);
  }
  @GetMapping("/applications/{applicationId}/users/{subject}") public Object applicationLatest(@AuthenticationPrincipal Jwt jwt,
      @PathVariable String applicationId,@PathVariable String subject,@RequestParam String organizationId) {
    return latest(jwt,subject,organizationId,applicationId);
  }
  @GetMapping("/evaluations/{id}") public Object evaluation(@AuthenticationPrincipal Jwt jwt,@PathVariable UUID id) {
    var result=service.get(id);access.subject(jwt,result.organizationId(),result.applicationId(),result.subjectId());return result;
  }
  @GetMapping("/evaluations/{id}/signals") public Object signals(@AuthenticationPrincipal Jwt jwt,@PathVariable UUID id) {
    var result=service.get(id);access.admin(jwt,result.organizationId());return result.categories();
  }
  @GetMapping("/decisions") public Object history(@AuthenticationPrincipal Jwt jwt,@RequestParam String organizationId,
      @RequestParam(defaultValue="100") int limit) {
    access.admin(jwt,organizationId);
    return repository.jdbc().queryForList("select id,subject_id,application_id,session_id,configuration_version,score,outcome,complete,reason_codes,evaluated_at from trust_evaluation where organization_id=? order by evaluated_at desc limit ?",
      organizationId,Math.max(1,Math.min(limit,500)));
  }
  @GetMapping("/events") public Object events(@AuthenticationPrincipal Jwt jwt,@RequestParam String organizationId,
      @RequestParam(defaultValue="100") int limit) {
    access.admin(jwt,organizationId);
    return repository.jdbc().queryForList("select id,subject_id,application_id,session_id,signal_type,outcome,source,observed_at from trust_framework_signal where organization_id=? order by observed_at desc limit ?",
      organizationId,Math.max(1,Math.min(limit,500)));
  }
}
