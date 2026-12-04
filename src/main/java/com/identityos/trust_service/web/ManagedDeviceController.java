package com.identityos.trust_service.web;

import com.identityos.trust_service.framework.TrustAccess;
import com.identityos.trust_service.service.ManagedDeviceService;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/trust/managed-devices")
public class ManagedDeviceController {
  private final ManagedDeviceService devices;
  private final TrustAccess access;
  public ManagedDeviceController(ManagedDeviceService devices, TrustAccess access) { this.devices=devices; this.access=access; }
  public record ProvisionRequest(String organizationId,String applicationId,String subjectId,String displayName) {}

  /** The credential is returned only once and must be delivered securely to the target browser. */
  @PostMapping
  public ResponseEntity<ManagedDeviceService.Provisioned> provision(@AuthenticationPrincipal Jwt jwt,@RequestBody ProvisionRequest request) {
    if(request.organizationId()==null || request.organizationId().isBlank()) throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.BAD_REQUEST,"Organisation is required");
    access.admin(jwt,request.organizationId());
    return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(devices.provision(request.organizationId(),request.applicationId(),request.subjectId(),request.displayName(),jwt.getSubject()));
  }
}
