package com.identityos.trust_service;

import static com.identityos.trust_service.framework.TrustModel.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import com.identityos.trust_service.framework.*;
import java.math.BigDecimal;
import java.time.OffsetDateTime;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.server.ResponseStatusException;

class IntegrationTrustTests {
  private final OffsetDateTime now=OffsetDateTime.parse("2026-11-17T00:00:00Z");
  private final TrustCalculator calculator=new TrustCalculator();
  private BigDecimal n(String value) { return new BigDecimal(value); }
  private Parameter p(String code,boolean mandatory) { return new Parameter(code,code,"",code,"BINARY","1","test",mandatory,true,n("50"),300,mandatory?"FAIL_SAFE":"INCOMPLETE","HIGH"); }
  private ParameterConfig pc(String code,String weight,String policy) { return new ParameterConfig(code,true,n(weight),policy,300); }
  private Configuration config(List<CategoryConfig> categories) { return new Configuration(UUID.randomUUID(),"org",1,"ACTIVE",new Thresholds(n("80"),n("50")),categories,"admin","admin",now,now); }
  private TrustCalculator.Evidence event(String code,String outcome) { return new TrustCalculator.Evidence(UUID.randomUUID(),code,outcome,now); }

  @Test void documentExampleCalculates83WithoutIntermediateRounding() {
    String[] scores={"80","90","70","95","75","90","80"};String[] weights={"25","15","10","15","15","10","10"};
    var master=new ArrayList<Category>();var categories=new ArrayList<CategoryConfig>();var evidence=new HashMap<String,TrustCalculator.Evidence>();
    for(int i=0;i<scores.length;i++) {
      String code="C"+i,yes=code+"Y",no=code+"N";
      master.add(new Category(code,code,"",n(weights[i]),List.of(p(yes,false),p(no,false))));
      categories.add(new CategoryConfig(code,true,n(weights[i]),List.of(pc(yes,scores[i],"INCOMPLETE"),pc(no,n("100").subtract(n(scores[i])).toPlainString(),"INCOMPLETE"))));
      evidence.put(yes,event(yes,"SUCCESS"));evidence.put(no,event(no,"FAILED"));
    }
    var result=calculator.calculate(config(categories),master,evidence,now);
    assertEquals(0,n("83").compareTo(result.score()));assertTrue(result.complete());
  }
  @Test void missingDataDoesNotProduceFreeTrust() {
    var c=new Category("C","C","",n("100"),List.of(p("P",false)));
    var result=calculator.calculate(config(List.of(new CategoryConfig("C",true,n("100"),List.of(pc("P","100","INCOMPLETE"))))),List.of(c),Map.of(),now);
    assertFalse(result.complete());assertEquals(0,result.score().signum());assertTrue(result.reasonCodes().contains("P_MISSING"));
  }
  @Test void exclusionRenormalisesOnlyEligibleParameters() {
    var c=new Category("C","C","",n("100"),List.of(p("P",false),p("Q",false)));
    var result=calculator.calculate(config(List.of(new CategoryConfig("C",true,n("100"),List.of(pc("P","40","EXCLUDE"),pc("Q","60","EXCLUDE"))))),
      List.of(c),Map.of("Q",event("Q","SUCCESS")),now);
    assertTrue(result.complete());assertEquals(0,n("100").compareTo(result.score()));
  }
  @Test void excludingEverySignalIsIncomplete() {
    var c=new Category("C","C","",n("100"),List.of(p("P",false)));
    var result=calculator.calculate(config(List.of(new CategoryConfig("C",true,n("100"),List.of(pc("P","100","EXCLUDE"))))),List.of(c),Map.of(),now);
    assertFalse(result.complete());assertEquals(0,result.score().signum());
  }
  @Test void mandatoryFailureSurvivesCategoryDisabled() {
    var c=new Category("C","C","",n("0"),List.of(p("P",true)));
    var result=calculator.calculate(config(List.of(new CategoryConfig("C",false,n("0"),List.of(pc("P","100","FAIL_SAFE"))))),List.of(c),Map.of("P",event("P","FAILED")),now);
    assertEquals(List.of("P_MANDATORY_FAILURE"),result.mandatoryFailures());
  }
  @Test void staleAndUnavailableMandatoryEvidenceFailClosed() {
    var c=new Category("C","C","",n("100"),List.of(p("P",true)));
    var configuration=config(List.of(new CategoryConfig("C",true,n("100"),List.of(pc("P","100","FAIL_SAFE")))));
    for(var evidence:List.of(new TrustCalculator.Evidence(UUID.randomUUID(),"P","SUCCESS",now.minusSeconds(301)),event("P","UNAVAILABLE"))) {
      var result=calculator.calculate(configuration,List.of(c),Map.of("P",evidence),now);
      assertFalse(result.complete());assertFalse(result.mandatoryFailures().isEmpty());
    }
  }
  @Test void neutralFallbackIsExplicitAndNotPerfect() {
    var c=new Category("C","C","",n("100"),List.of(p("P",false)));
    var result=calculator.calculate(config(List.of(new CategoryConfig("C",true,n("100"),List.of(pc("P","100","NEUTRAL"))))),List.of(c),Map.of(),now);
    assertEquals(0,n("50").compareTo(result.score()));assertTrue(result.reasonCodes().contains("P_MISSING"));
  }
  @Test void validationRejectsBadTotalsAndMandatoryDowngrade() {
    var service=new TrustConfigurationService(mock(TrustConfigurationRepository.class));
    var c=new Category("C","C","",n("100"),List.of(p("P",true)));
    var result=service.validate(new Draft(new Thresholds(n("50"),n("80")),List.of(new CategoryConfig("C",true,n("99"),List.of(pc("P","99","EXCLUDE"))))),List.of(c));
    assertFalse(result.valid());assertTrue(result.errors().size()>=4);
  }
  @Test void organisationAdminCannotCrossTenantBoundary() {
    var access=new TrustAccess();var jwt=Jwt.withTokenValue("test").header("alg","none").subject("admin").claim("organization_id","org-a")
      .claim("realm_access",Map.of("roles",List.of("ORGANISATION_ADMIN"))).build();
    assertDoesNotThrow(() -> access.admin(jwt,"org-a"));assertThrows(ResponseStatusException.class,() -> access.admin(jwt,"org-b"));
    assertThrows(ResponseStatusException.class,() -> access.subject(jwt,"org-b","app","subject"));
  }
  @Test void applicationServiceCannotForgeInternalSignals() {
    var jwt=Jwt.withTokenValue("test").header("alg","none").subject("service").claim("azp","identityos-app-service").claim("scope","identityos:internal").build();
    assertThrows(ResponseStatusException.class,() -> new TrustAccess().internal(jwt,"org","app"));
  }
}
