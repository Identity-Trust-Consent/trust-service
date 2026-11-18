package com.identityos.trust_service.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.Map;

public record TrustEvaluationRequest(
    @NotBlank @Size(max=64) String subjectType,
    @NotBlank @Size(max=256) String subjectId,
    @NotBlank @Size(max=128) String organizationId,
    @NotBlank @Size(max=128) String applicationId,
    @Size(max=128) String sessionId,
    Map<String, Object> context) {}
