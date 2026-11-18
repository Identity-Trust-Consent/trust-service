package com.identityos.trust_service.framework;

import static com.identityos.trust_service.framework.TrustModel.*;
import java.math.BigDecimal;
import java.util.*;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

@Service
public class TrustConfigurationService {
  private static final BigDecimal HUNDRED=new BigDecimal("100");
  private final TrustConfigurationRepository repository;
  public TrustConfigurationService(TrustConfigurationRepository repository) { this.repository=repository; }
  public Draft defaults() {
    return new Draft(new Thresholds(new BigDecimal("80"),new BigDecimal("50")),repository.master().stream().map(c ->
      new CategoryConfig(c.code(),true,c.defaultWeight(),c.parameters().stream().map(p ->
        new ParameterConfig(p.code(),p.enabledByDefault(),p.defaultWeight(),p.missingDataPolicy(),p.freshnessSeconds())).toList())).toList());
  }
  public Validation validate(Draft draft,List<Category> master) {
    var errors=new ArrayList<String>();
    if(draft==null || draft.thresholds()==null || draft.categories()==null) return new Validation(false,List.of("Thresholds and categories are required"));
    var t=draft.thresholds();
    if(!percentage(t.allowMinimum()) || !percentage(t.stepUpMinimum()) || t.stepUpMinimum().compareTo(t.allowMinimum())>=0)
      errors.add("Thresholds must satisfy 0 <= step-up minimum < allow minimum <= 100");
    var known=new HashMap<String,Category>(); master.forEach(c -> known.put(c.code(),c));
    var seen=new HashSet<String>(); BigDecimal total=BigDecimal.ZERO;
    for(var c:draft.categories()) {
      if(c==null || c.code()==null || !known.containsKey(c.code()) || !seen.add(c.code())) { errors.add("Unknown or duplicate category"); continue; }
      if(!percentage(c.weight())) errors.add(c.code()+": weight must be between 0 and 100 with at most four decimals");
      else if(c.enabled()) total=total.add(c.weight());
      if(c.parameters()==null) { errors.add(c.code()+": parameters required"); continue; }
      var params=new HashMap<String,Parameter>();known.get(c.code()).parameters().forEach(p -> params.put(p.code(),p));
      var found=new HashSet<String>();BigDecimal subtotal=BigDecimal.ZERO; int enabled=0;
      for(var p:c.parameters()) {
        if(p==null || !params.containsKey(p.code()) || !found.add(p.code())) { errors.add(c.code()+": unknown or duplicate parameter");continue; }
        Parameter definition=params.get(p.code());
        if(!"BINARY".equals(definition.scoringRule())) errors.add(p.code()+": unsupported scoring rule");
        if(!percentage(p.weight())) errors.add(p.code()+": invalid weight");
        else if(p.enabled()) { subtotal=subtotal.add(p.weight());enabled++; }
        if(p.freshnessSeconds()<1 || p.freshnessSeconds()>definition.freshnessSeconds()) errors.add(p.code()+": freshness must be within platform maximum "+definition.freshnessSeconds());
        if(!Set.of("INCOMPLETE","NEUTRAL","EXCLUDE","FAIL_SAFE").contains(Objects.toString(p.missingDataPolicy(),""))) errors.add(p.code()+": unsupported missing-data policy");
        if(definition.mandatory() && (!p.enabled() || !"FAIL_SAFE".equals(p.missingDataPolicy()))) errors.add(p.code()+": mandatory control must remain enabled with FAIL_SAFE");
      }
      if(!found.equals(params.keySet())) errors.add(c.code()+": include every master parameter, disabling only optional parameters");
      if(c.enabled() && (enabled==0 || subtotal.compareTo(HUNDRED)!=0)) errors.add(c.code()+": enabled parameter weights must total 100%");
    }
    if(!seen.equals(known.keySet())) errors.add("Include every master category; unused categories may be disabled");
    if(total.compareTo(HUNDRED)!=0) errors.add("Enabled category weights must total 100%");
    return new Validation(errors.isEmpty(),errors);
  }
  private boolean percentage(BigDecimal value) { return value!=null && value.signum()>=0 && value.compareTo(HUNDRED)<=0 && value.stripTrailingZeros().scale()<=4; }
  private void shape(Draft draft) {
    // Drafts may have invalid totals, but must have a safe supported structure for persistence.
    var errors=validate(draft,repository.master()).errors().stream().filter(e -> !e.contains("must total 100%")).toList();
    if(!errors.isEmpty()) throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,String.join("; ",errors));
  }
  @Transactional
  public Configuration create(String org,Draft draft,String actor,String correlation) {
    if(draft==null) draft=defaults();shape(draft);repository.lock(org);UUID id=UUID.randomUUID();
    repository.saveDraft(org,id,draft,actor);var saved=repository.get(org,id);
    repository.audit(org,actor,"TRUST_CONFIGURATION_CREATED",id,saved.version(),null,saved,correlation);return saved;
  }
  @Transactional
  public Configuration update(String org,UUID id,Draft draft,String actor,String correlation) {
    repository.lock(org);var old=repository.get(org,id);
    if(!Set.of("DRAFT","VALIDATED").contains(old.status())) throw new ResponseStatusException(HttpStatus.CONFLICT,"Published configurations are immutable; create a new draft");
    shape(draft);repository.saveDraft(org,id,draft,actor);var saved=repository.get(org,id);
    repository.audit(org,actor,"TRUST_CONFIGURATION_UPDATED",id,saved.version(),old,saved,correlation);return saved;
  }
  @Transactional
  public Validation validate(String org,UUID id,String actor,String correlation) {
    repository.lock(org);var config=repository.get(org,id);
    if(!Set.of("DRAFT","VALIDATED").contains(config.status())) throw new ResponseStatusException(HttpStatus.CONFLICT,"Only drafts can be validated");
    var result=validate(new Draft(config.thresholds(),config.categories()),repository.master());
    repository.jdbc().update("update org_trust_configuration set status=? where id=?",result.valid()?"VALIDATED":"DRAFT",id);
    repository.audit(org,actor,"TRUST_CONFIGURATION_VALIDATED",id,config.version(),null,result,correlation);return result;
  }
  @Transactional
  public Configuration publish(String org,UUID id,String actor,String correlation) {
    repository.lock(org);var config=repository.get(org,id);
    if(!"VALIDATED".equals(config.status())) throw new ResponseStatusException(HttpStatus.CONFLICT,"Validate the saved draft before publishing");
    var validation=validate(new Draft(config.thresholds(),config.categories()),repository.master());
    if(!validation.valid()) throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,String.join("; ",validation.errors()));
    repository.jdbc().update("update org_trust_configuration set status='RETIRED' where organization_id=? and status='ACTIVE'",org);
    repository.jdbc().update("update org_trust_configuration set status='ACTIVE',published_by=?,published_at=now() where id=?",actor,id);
    var saved=repository.get(org,id);repository.audit(org,actor,"TRUST_CONFIGURATION_PUBLISHED",id,saved.version(),config,saved,correlation);return saved;
  }
}
