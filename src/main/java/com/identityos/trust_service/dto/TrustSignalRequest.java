package com.identityos.trust_service.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.time.OffsetDateTime;
import java.util.Map;

public record TrustSignalRequest(
    @NotBlank @Size(max=64) String subjectType,
    @NotBlank @Size(max=256) String subjectId,
    @NotBlank @Size(max=128) String organizationId,
    @NotBlank @Size(max=128) String applicationId,
    @Size(max=128) String sessionId,
    @NotBlank @Size(max=128) String signalType,
    @NotBlank @Size(max=100) String outcome,
    Double weight,
    String source,
    Map<String, Object> metadata,
    OffsetDateTime occurredAt,
    java.util.UUID eventId) {
  public TrustSignalRequest(String subjectType,String subjectId,String organizationId,String applicationId,String sessionId,
      String signalType,String outcome,Double weight,String source,Map<String,Object> metadata,OffsetDateTime occurredAt) {
    this(subjectType,subjectId,organizationId,applicationId,sessionId,signalType,outcome,weight,source,metadata,occurredAt,null);
  }
}
