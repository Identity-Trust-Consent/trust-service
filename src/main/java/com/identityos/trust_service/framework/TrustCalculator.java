package com.identityos.trust_service.framework;

import static com.identityos.trust_service.framework.TrustModel.*;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.OffsetDateTime;
import java.util.*;

/** Pure deterministic calculator; security gates are evaluated even for disabled categories. */
public class TrustCalculator {
  public record Evidence(UUID id, String signalType, String outcome, OffsetDateTime observedAt) {}
  private static final BigDecimal HUNDRED = new BigDecimal("100");
  public Calculation calculate(Configuration config, List<Category> master, Map<String,Evidence> evidence,
      OffsetDateTime now) {
    var reasons = new LinkedHashSet<String>();
    var failures = new LinkedHashSet<String>();
    var categories = new ArrayList<CategoryResult>();
    boolean complete = true;
    BigDecimal overall = BigDecimal.ZERO;
    var configured = new HashMap<String,CategoryConfig>();
    config.categories().forEach(c -> configured.put(c.code(),c));
    for (Category category : master) {
      CategoryConfig cc = configured.get(category.code());
      var parameters = new HashMap<String,ParameterConfig>();
      if (cc != null) cc.parameters().forEach(p -> parameters.put(p.code(),p));
      var results = new ArrayList<SignalResult>();
      BigDecimal eligible = BigDecimal.ZERO;
      for (Parameter parameter : category.parameters()) {
        ParameterConfig pc = parameters.get(parameter.code());
        boolean enabled = cc != null && cc.enabled() && pc != null && pc.enabled();
        if (!enabled && !parameter.mandatory()) continue;
        long freshness = pc == null ? parameter.freshnessSeconds() : pc.freshnessSeconds();
        String policy = parameter.mandatory() ? "FAIL_SAFE" : pc.missingDataPolicy();
        Evidence event = evidence.get(parameter.signalType());
        String status = event == null ? "MISSING" : event.observedAt().isAfter(now) ? "INVALID"
            : event.observedAt().plusSeconds(freshness).isBefore(now) ? "STALE" : "AVAILABLE";
        BigDecimal value = null;
        if ("AVAILABLE".equals(status)) {
          if ("SUCCESS".equals(event.outcome())) value = HUNDRED;
          else if ("FAILED".equals(event.outcome())) value = BigDecimal.ZERO;
          else status = "UNAVAILABLE";
        }
        boolean mandatoryFailure = parameter.mandatory() && (value == null || value.signum() == 0);
        String reason = parameter.code()+"_"+(mandatoryFailure ? "MANDATORY_FAILURE" : status.equals("AVAILABLE")
            ? value.signum() == 0 ? "FAILED" : "PASSED" : status);
        if (mandatoryFailure) failures.add(reason);
        if (!"AVAILABLE".equals(status)) {
          if (policy.equals("NEUTRAL")) value = new BigDecimal("50");
          else if (!policy.equals("EXCLUDE")) { complete = false; value = BigDecimal.ZERO; }
        }
        BigDecimal weight = enabled ? pc.weight() : BigDecimal.ZERO;
        if (value != null) eligible = eligible.add(weight);
        results.add(new SignalResult(parameter.code(),parameter.signalType(),parameter.ruleVersion(),status,
            event == null ? null : event.outcome(),value,weight,BigDecimal.ZERO,reason,
            event == null ? null : event.observedAt(),event == null ? null : event.id(),mandatoryFailure));
        reasons.add(reason);
      }
      boolean enabled = cc != null && cc.enabled();
      if (enabled && eligible.signum() == 0) { complete = false; reasons.add(category.code()+"_NO_ELIGIBLE_SIGNALS"); }
      BigDecimal categoryScore = BigDecimal.ZERO;
      var effective = new ArrayList<SignalResult>();
      for (SignalResult s : results) {
        BigDecimal weight = s.score() == null || eligible.signum() == 0 ? BigDecimal.ZERO
            : s.configuredWeight().multiply(HUNDRED).divide(eligible,10,RoundingMode.HALF_UP);
        if (s.score() != null) categoryScore = categoryScore.add(s.score().multiply(weight).divide(HUNDRED));
        effective.add(new SignalResult(s.code(),s.signalType(),s.ruleVersion(),s.status(),s.rawOutcome(),s.score(),
            s.configuredWeight(),weight,s.reasonCode(),s.observedAt(),s.eventId(),s.mandatoryFailure()));
      }
      BigDecimal categoryWeight = enabled ? cc.weight() : BigDecimal.ZERO;
      BigDecimal contribution = categoryScore.multiply(categoryWeight).divide(HUNDRED);
      overall = overall.add(contribution);
      categories.add(new CategoryResult(category.code(),category.name(),categoryWeight,categoryScore,contribution,effective));
    }
    return new Calculation(overall.setScale(4,RoundingMode.HALF_UP),complete,List.copyOf(reasons),List.copyOf(failures),categories);
  }
}
