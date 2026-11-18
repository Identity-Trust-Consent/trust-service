package com.identityos.trust_service.framework;

import java.math.BigDecimal;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;

/** Versioned API and calculation contracts. Weights are percentages, never event-supplied points. */
public final class TrustModel {
  private TrustModel() {}
  public record Parameter(String code, String name, String description, String signalType,
      String scoringRule, String ruleVersion, String dataSource, boolean mandatory,
      boolean enabledByDefault, BigDecimal defaultWeight, long freshnessSeconds,
      String missingDataPolicy, String severity) {}
  public record Category(String code, String name, String description, BigDecimal defaultWeight,
      List<Parameter> parameters) {}
  public record ParameterConfig(String code, boolean enabled, BigDecimal weight,
      String missingDataPolicy, long freshnessSeconds) {}
  public record CategoryConfig(String code, boolean enabled, BigDecimal weight,
      List<ParameterConfig> parameters) {}
  public record Thresholds(BigDecimal allowMinimum, BigDecimal stepUpMinimum) {}
  public record Configuration(UUID id, String organizationId, long version, String status,
      Thresholds thresholds, List<CategoryConfig> categories, String createdBy, String publishedBy,
      OffsetDateTime createdAt, OffsetDateTime publishedAt) {}
  public record Draft(Thresholds thresholds, List<CategoryConfig> categories) {}
  public record Validation(boolean valid, List<String> errors) {}
  public record SignalResult(String code, String signalType, String ruleVersion, String status,
      String rawOutcome, BigDecimal score, BigDecimal configuredWeight, BigDecimal effectiveWeight,
      String reasonCode, OffsetDateTime observedAt, UUID eventId, boolean mandatoryFailure) {}
  public record CategoryResult(String code, String name, BigDecimal weight, BigDecimal score,
      BigDecimal contribution, List<SignalResult> signals) {}
  public record Calculation(BigDecimal score, boolean complete, List<String> reasonCodes,
      List<String> mandatoryFailures, List<CategoryResult> categories) {}
}
