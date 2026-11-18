package com.identityos.trust_service.framework;

import static com.identityos.trust_service.framework.TrustModel.*;
import java.math.BigDecimal;
import java.util.*;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/** Platform administrators may edit descriptions/defaults. Signal semantics and mandatory gates are stable. */
@Service
public class TrustMasterService {
  private final TrustConfigurationRepository repository;
  public TrustMasterService(TrustConfigurationRepository repository) { this.repository=repository; }
  @Transactional
  public Category update(String code,Category requested,String actor) {
    repository.lock("__platform__");
    var existing=repository.master().stream().filter(c -> c.code().equals(code)).findFirst()
      .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND,"Master category not found"));
    if(requested==null || !code.equals(requested.code()) || requested.name()==null || requested.name().isBlank()
        || requested.description()==null || !percentage(requested.defaultWeight()) || requested.parameters()==null
        || requested.parameters().size()!=existing.parameters().size()) invalid();
    var seen=new HashSet<String>();BigDecimal sum=BigDecimal.ZERO;
    for(var p:requested.parameters()) {
      if(p==null || p.code()==null) invalid();
      var old=existing.parameters().stream().filter(v -> v.code().equals(p.code())).findFirst().orElse(null);
      if(old==null || !seen.add(p.code()) || !Objects.equals(old.signalType(),p.signalType())
          || !Objects.equals(old.scoringRule(),p.scoringRule()) || !Objects.equals(old.ruleVersion(),p.ruleVersion())
          || !Objects.equals(old.dataSource(),p.dataSource()) || old.freshnessSeconds()!=p.freshnessSeconds()
          || !Objects.equals(old.severity(),p.severity())
          || old.mandatory()!=p.mandatory() || p.name()==null || p.name().isBlank() || p.description()==null
          || !percentage(p.defaultWeight()) || p.freshnessSeconds()<1
          || (p.mandatory() && (!p.enabledByDefault() || !"FAIL_SAFE".equals(p.missingDataPolicy())))
          || !Set.of("INCOMPLETE","FAIL_SAFE","EXCLUDE","NEUTRAL").contains(Objects.toString(p.missingDataPolicy(),""))) invalid();
      if(p.enabledByDefault()) sum=sum.add(p.defaultWeight());
    }
    if(sum.compareTo(new BigDecimal("100"))!=0) invalid();
    repository.jdbc().update("update trust_category_master set name=?,description=?,default_weight=?,updated_at=now() where code=?",
      requested.name(),requested.description(),requested.defaultWeight(),code);
    for(var p:requested.parameters()) repository.jdbc().update("""
      update trust_subcategory_master set name=?,description=?,default_enabled=?,default_weight=?,missing_data_policy=? where code=?
      """,p.name(),p.description(),p.enabledByDefault(),p.defaultWeight(),p.missingDataPolicy(),p.code());
    UUID id=UUID.randomUUID();repository.audit("__platform__",actor,"TRUST_MASTER_UPDATED",id,null,existing,requested,id.toString());
    return repository.master().stream().filter(c -> c.code().equals(code)).findFirst().orElseThrow();
  }
  private boolean percentage(BigDecimal value) { return value!=null && value.signum()>=0 && value.compareTo(new BigDecimal("100"))<=0 && value.stripTrailingZeros().scale()<=4; }
  private void invalid() { throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,"Invalid master defaults. Signal codes, rules and mandatory controls cannot be changed; enabled default parameter weights must total 100%"); }
}
