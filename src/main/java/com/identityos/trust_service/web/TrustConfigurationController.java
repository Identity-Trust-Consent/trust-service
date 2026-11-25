package com.identityos.trust_service.web;

import static com.identityos.trust_service.framework.TrustModel.*;
import com.identityos.trust_service.framework.*;
import java.util.*;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.*;

@RestController
public class TrustConfigurationController {
  private final TrustConfigurationRepository repository;
  private final TrustConfigurationService service;
  private final TrustAccess access;
  private final TrustMasterService master;
  public TrustConfigurationController(TrustConfigurationRepository repository,TrustConfigurationService service,TrustAccess access,TrustMasterService master) {
    this.repository=repository;this.service=service;this.access=access;this.master=master;
  }
  @GetMapping("/api/v1/trust/master/categories") public Object master() { return repository.master(); }
  @PutMapping("/api/v1/trust/master/categories/{code}") public Object updateMaster(@AuthenticationPrincipal Jwt jwt,
      @PathVariable String code,@RequestBody Category category) {
    if(!access.platform(jwt)) TrustAccess.denied();return master.update(code,category,jwt.getSubject());
  }
  @GetMapping("/api/v1/organisations/{org}/trust-configurations") public Object list(@AuthenticationPrincipal Jwt jwt,@PathVariable String org) {
    access.admin(jwt,org);return repository.list(org);
  }
  @GetMapping("/api/v1/organisations/{org}/trust-configurations/{id}") public Object get(@AuthenticationPrincipal Jwt jwt,@PathVariable String org,@PathVariable UUID id) {
    access.admin(jwt,org);return repository.get(org,id);
  }
  @PostMapping("/api/v1/organisations/{org}/trust-configurations") public Object create(@AuthenticationPrincipal Jwt jwt,@PathVariable String org,
      @RequestBody(required=false) Draft draft) {
    access.admin(jwt,org);return service.create(org,draft,jwt.getSubject(),UUID.randomUUID().toString());
  }
  @PutMapping("/api/v1/organisations/{org}/trust-configurations/{id}") public Object update(@AuthenticationPrincipal Jwt jwt,@PathVariable String org,
      @PathVariable UUID id,@RequestBody Draft draft) {
    access.admin(jwt,org);return service.update(org,id,draft,jwt.getSubject(),UUID.randomUUID().toString());
  }
  @PostMapping("/api/v1/organisations/{org}/trust-configurations/{id}/validate") public Object validate(@AuthenticationPrincipal Jwt jwt,@PathVariable String org,@PathVariable UUID id) {
    access.admin(jwt,org);return service.validate(org,id,jwt.getSubject(),UUID.randomUUID().toString());
  }
  @PostMapping("/api/v1/organisations/{org}/trust-configurations/{id}/publish") public Object publish(@AuthenticationPrincipal Jwt jwt,@PathVariable String org,@PathVariable UUID id) {
    access.admin(jwt,org);return service.publish(org,id,jwt.getSubject(),UUID.randomUUID().toString());
  }
  @GetMapping("/api/v1/organisations/{org}/trust-audit") public Object audit(@AuthenticationPrincipal Jwt jwt,@PathVariable String org) {
    // The configuration screen only needs audit metadata. Returning PostgreSQL JSONB
    // snapshots here can produce an HTTP 500 when the JDBC driver exposes them as
    // PGobject values that the web serializer cannot represent.
    access.admin(jwt,org);return repository.jdbc().queryForList("select id,actor_id,action,entity_id,configuration_version,correlation_id,created_at from trust_audit_event where organization_id=? order by created_at desc limit 100",org);
  }
}
