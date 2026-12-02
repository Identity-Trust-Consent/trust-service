package com.identityos.trust_service.service;

import static com.identityos.trust_service.framework.TrustModel.*;
import com.identityos.trust_service.framework.*;
import com.identityos.trust_service.dto.*;
import java.time.OffsetDateTime;
import java.util.*;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class TrustScoringService {
  private final TrustConfigurationRepository repository;
  private final TrustEvidenceCollector collector;
  private final TrustCalculator calculator=new TrustCalculator();
  @org.springframework.beans.factory.annotation.Autowired
  public TrustScoringService(TrustConfigurationRepository repository,TrustEvidenceCollector collector) {
    this.repository=repository;this.collector=collector;
  }
  /** For isolated calculator/persistence tests without external evidence sources. */
  public TrustScoringService(TrustConfigurationRepository repository) { this(repository,null); }

  @Transactional
  public Map<String,Object> recordSignal(TrustSignalRequest request,String producer) {
    return recordSignal(request,producer,false);
  }
  private Map<String,Object> recordSignal(TrustSignalRequest request,String producer,boolean collected) {
    requireContext(request.organizationId(),request.applicationId());
    if(!"USER".equals(request.subjectType())) throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,"Only canonical USER subjects are supported");
    if(request.weight()!=null) throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,"Signal weights are configured by the organisation, not supplied by producers");
    String type="LOGIN_FAILED".equals(request.signalType())?"LOGIN_SUCCESS":request.signalType();
    if(repository.master().stream().flatMap(c -> c.parameters().stream()).noneMatch(p -> p.signalType().equals(type)))
      throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,"Unsupported trust signal; use a configured parameter signal type");
    var allowed = switch(producer) {
      case "identityos-onboarding-trust" -> Set.of("LOGIN_SUCCESS","PROFILE_VERIFIED");
      case "identityos-authentication-trust" -> Set.of("LOGIN_SUCCESS","MFA_VERIFIED","SESSION_VALID","REAUTHENTICATED","ACCOUNT_ACTIVE");
      case "identityos-telemetry-trust" -> Set.of("DEVICE_RECOGNIZED","DEVICE_POSTURE","DEVICE_SESSION_CONTINUITY","NETWORK_REPUTATION","APPROVED_NETWORK","LOCATION_CHECK","IMPOSSIBLE_TRAVEL_CLEAR","ANONYMOUS_NETWORK_CLEAR","ACTIVITY_CHECK","BASELINE_CHECK","COMPROMISE_CLEAR","INCIDENTS_CLEAR","ACCOUNT_TAKEOVER_CLEAR","POLICY_VIOLATIONS_CLEAR");
      default -> Set.<String>of();
    };
    if(!collected && !allowed.contains(type)) throw new ResponseStatusException(HttpStatus.FORBIDDEN,"Producer is not authorised for this signal type");
    if(!Set.of("SUCCESS","FAILED","UNAVAILABLE").contains(Objects.toString(request.outcome(),"")))
      throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,"Outcome must be SUCCESS, FAILED or UNAVAILABLE");
    if(Set.of("LOGIN_SUCCESS","MFA_VERIFIED","SESSION_VALID","REAUTHENTICATED").contains(type)
        && (request.sessionId()==null || request.sessionId().isBlank()) && !(collected && !"SUCCESS".equals(request.outcome())))
      throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,"Session signals require a canonical session ID");
    OffsetDateTime observed=request.occurredAt()==null?OffsetDateTime.now():request.occurredAt();
    if(observed.isAfter(OffsetDateTime.now())) throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,"Signal timestamp must not be in the future");
    UUID id=request.eventId()==null?UUID.randomUUID():request.eventId();
    int written=repository.jdbc().update("""
      insert into trust_framework_signal(id,organization_id,application_id,subject_type,subject_id,session_id,signal_type,outcome,source,observed_at)
      values (?,?,?,?,?,?,?,?,?,?) on conflict(id) do nothing
      """,id,request.organizationId(),request.applicationId(),request.subjectType(),request.subjectId(),request.sessionId(),type,
      request.outcome(),producer,observed);
    if(written==0) {
      int same=repository.jdbc().queryForObject("""
        select count(*) from trust_framework_signal where id=? and organization_id=? and application_id=?
        and subject_id=? and subject_type=? and session_id is not distinct from ? and signal_type=? and outcome=? and source=?
        """,Integer.class,id,request.organizationId(),request.applicationId(),request.subjectId(),request.subjectType(),request.sessionId(),type,request.outcome(),producer);
      if(same!=1) throw new ResponseStatusException(HttpStatus.CONFLICT,"Event ID already belongs to different evidence");
    }
    return Map.of("eventId",id,"status",written==1?"RECORDED":"DUPLICATE");
  }

  @Transactional
  public TrustScoreResponse evaluate(TrustEvaluationRequest request) {
    requireContext(request.organizationId(),request.applicationId());
    if(!"USER".equals(request.subjectType())) throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,"Only USER evaluations are supported");
    // Both interactive and administrator paths refresh authoritative evidence. An administrator
    // request may resolve the user's active application session from Keycloak.
    if(collector!=null) {
      var collected=collector.collect(request);request=collected.request();
      for(var item:collected.observations()) recordSignal(new TrustSignalRequest("USER",request.subjectId(),
        request.organizationId(),request.applicationId(),item.sessionId(),item.type(),item.outcome(),null,item.source(),
        Map.of(),item.observedAt()),item.source(),true);
    }
    // Keep the logout-safe profile evaluation only when no active application session was
    // resolved. When a session is available, both views use the same calculation.
    boolean profileEvaluation=request.sessionId()==null;
    repository.lock(request.organizationId());
    Configuration config=repository.active(request.organizationId());
    var master=repository.master();
    if(profileEvaluation) {
      config=withoutLiveSession(config);
      master=withoutLiveSessionRequirement(master);
    }
    var evidence=new HashMap<String,TrustCalculator.Evidence>();
    String evidenceQuery=profileEvaluation?"""
      select distinct on (signal_type) id,signal_type,outcome,observed_at from trust_framework_signal
      where organization_id=? and application_id=? and subject_type=? and subject_id=?
      order by signal_type,observed_at desc,received_at desc,id desc
      """:"""
      select distinct on (signal_type) id,signal_type,outcome,observed_at from trust_framework_signal
      where organization_id=? and application_id=? and subject_type=? and subject_id=?
      and (session_id is null or session_id=?)
      order by signal_type,observed_at desc,received_at desc,id desc
      """;
    var mapper=(org.springframework.jdbc.core.RowCallbackHandler) rs -> {
        evidence.put(rs.getString("signal_type"),new TrustCalculator.Evidence(rs.getObject("id",UUID.class),rs.getString("signal_type"),
          rs.getString("outcome"),rs.getObject("observed_at",OffsetDateTime.class)));
      };
    if(profileEvaluation) repository.jdbc().query(evidenceQuery,mapper,request.organizationId(),request.applicationId(),request.subjectType(),request.subjectId());
    else repository.jdbc().query(evidenceQuery,mapper,request.organizationId(),request.applicationId(),request.subjectType(),request.subjectId(),request.sessionId());
    OffsetDateTime now=OffsetDateTime.now();
    Calculation calculation=calculator.calculate(config,master,evidence,now);
    // Missing optional evidence remains visible through `complete` and the reason codes, but it
    // must not replace a threshold-based access decision. Mandatory controls always fail closed.
    String decision=!calculation.mandatoryFailures().isEmpty()?"DENY":
      calculation.score().compareTo(config.thresholds().allowMinimum())>=0?"ALLOW":
      calculation.score().compareTo(config.thresholds().stepUpMinimum())>=0?"STEP_UP_AUTHENTICATION":"DENY";
    String level=decision.equals("ALLOW")?"HIGH":decision.equals("STEP_UP_AUTHENTICATION")?"MEDIUM":"LOW";
    UUID id=UUID.randomUUID();
    var response=new TrustScoreResponse(request.subjectType(),request.subjectId(),request.organizationId(),request.applicationId(),
      0,0,0,calculation.score().doubleValue(),level,decision,calculation.reasonCodes(),now,id,request.sessionId(),config.id(),
      config.version(),calculation.complete(),calculation.mandatoryFailures(),calculation.categories());
    repository.jdbc().update("""
      insert into trust_evaluation(id,organization_id,subject_type,subject_id,application_id,session_id,configuration_id,
      configuration_version,score,outcome,complete,reason_codes,mandatory_failures,configuration_snapshot,result,evaluated_at)
      values (?,?,?,?,?,?,?,?,?,?,?,?::jsonb,?::jsonb,?::jsonb,?::jsonb,?)
      """,id,request.organizationId(),request.subjectType(),request.subjectId(),request.applicationId(),request.sessionId(),config.id(),
      config.version(),calculation.score(),decision,calculation.complete(),repository.json(calculation.reasonCodes()),
      repository.json(calculation.mandatoryFailures()),repository.json(Map.of("configuration",config,"master",repository.master())),repository.json(response),now);
    for(var category:calculation.categories()) for(var signal:category.signals()) repository.jdbc().update("""
      insert into trust_evaluation_signal(evaluation_id,category_code,subcategory_code,raw_outcome,normalised_score,signal_status,reason_code,observed_at,evidence)
      values (?,?,?,?,?,?,?,?,?::jsonb)
      """,id,category.code(),signal.code(),signal.rawOutcome(),signal.score(),signal.status(),signal.reasonCode(),signal.observedAt(),repository.json(signal));
    repository.audit(request.organizationId(),request.subjectId(),"TRUST_EVALUATED",id,config.version(),null,
      Map.of("evaluationId",id,"decision",decision,"score",calculation.score(),"configurationVersion",config.version()),id.toString());
    return response;
  }
  @Transactional
  public TrustScoreResponse evaluateIntegration(TrustEvaluationRequest request) { return evaluate(request); }
  public TrustScoreResponse get(UUID id) {
    return repository.jdbc().query("select result::text from trust_evaluation where id=?",(rs,n) -> repository.read(rs.getString(1),TrustScoreResponse.class),id)
      .stream().findFirst().orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND,"Evaluation not found"));
  }
  public TrustScoreResponse latest(String org,String app,String subject) {
    requireContext(org,app);
    return repository.jdbc().query("""
      select result::text from trust_evaluation where organization_id=? and application_id=? and subject_id=?
      order by case when session_id is null then 1 else 0 end, evaluated_at desc limit 1
      """,
      (rs,n) -> repository.read(rs.getString(1),TrustScoreResponse.class),org,app,subject).stream().findFirst()
      .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND,"No evaluation exists; create an evaluation first"));
  }
  private void requireContext(String org,String app) {
    if(org==null || org.isBlank() || app==null || app.isBlank()) throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,"Organisation and application are required");
  }
  private Configuration withoutLiveSession(Configuration configuration) {
    var categories=configuration.categories().stream().map(category -> "SESSION".equals(category.code())
      ? new CategoryConfig(category.code(),false,category.weight(),category.parameters()) : category).toList();
    return new Configuration(configuration.id(),configuration.organizationId(),configuration.version(),configuration.status(),
      configuration.thresholds(),categories,configuration.createdBy(),configuration.publishedBy(),configuration.createdAt(),configuration.publishedAt());
  }
  private List<Category> withoutLiveSessionRequirement(List<Category> master) {
    return master.stream().map(category -> !"SESSION".equals(category.code())?category:
      new Category(category.code(),category.name(),category.description(),category.defaultWeight(),category.parameters().stream().map(parameter ->
        "SESSION_VALID".equals(parameter.code()) ? new Parameter(parameter.code(),parameter.name(),parameter.description(),parameter.signalType(),
          parameter.scoringRule(),parameter.ruleVersion(),parameter.dataSource(),false,parameter.enabledByDefault(),parameter.defaultWeight(),
          parameter.freshnessSeconds(),parameter.missingDataPolicy(),parameter.severity()) : parameter).toList())).toList();
  }
}
