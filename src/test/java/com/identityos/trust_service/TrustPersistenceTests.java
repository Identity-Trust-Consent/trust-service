package com.identityos.trust_service;

import static org.junit.jupiter.api.Assertions.*;
import com.identityos.trust_service.framework.*;
import com.identityos.trust_service.dto.*;
import com.identityos.trust_service.service.TrustScoringService;
import java.time.OffsetDateTime;
import java.util.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.*;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

/** Explicitly opt in with a disposable LOCAL PostgreSQL database. Never uses application.yaml's database. */
@EnabledIfEnvironmentVariable(named="TRUST_FRAMEWORK_TEST_DB_URL",matches="jdbc:postgresql://(127\\.0\\.0\\.1|localhost):[0-9]+/.*")
class TrustPersistenceTests {
  @Test void migrationPublishEvaluateIsolateAndPreserveHistory() {
    var source=new DriverManagerDataSource(System.getenv("TRUST_FRAMEWORK_TEST_DB_URL"),
      System.getenv().getOrDefault("TRUST_FRAMEWORK_TEST_DB_USER","trust_test"),System.getenv().getOrDefault("TRUST_FRAMEWORK_TEST_DB_PASSWORD",""));
    var setup=new JdbcTemplate(source);
    String schema="trust_test_"+UUID.randomUUID().toString().replace("-","");
    setup.execute("create schema "+schema);
    var scoped=new DriverManagerDataSource(System.getenv("TRUST_FRAMEWORK_TEST_DB_URL")+"?currentSchema="+schema,
      System.getenv().getOrDefault("TRUST_FRAMEWORK_TEST_DB_USER","trust_test"),System.getenv().getOrDefault("TRUST_FRAMEWORK_TEST_DB_PASSWORD",""));
    try {
      var migrations=new ResourceDatabasePopulator(new ClassPathResource("schema.sql"),new ClassPathResource("db/trust-framework.sql"));
      migrations.execute(scoped);migrations.execute(scoped); // Verify rerunning startup migrations preserves data.
      var jdbc=new JdbcTemplate(scoped);var repository=new TrustConfigurationRepository(jdbc);
      var configurations=new TrustConfigurationService(repository);var engine=new TrustScoringService(repository);
      var tx=new TransactionTemplate(new DataSourceTransactionManager(scoped));
      assertEquals(7,repository.master().size());
      var draft=tx.execute(s -> configurations.create("org-a",null,"admin","create"));
      assertTrue(tx.execute(s -> configurations.validate("org-a",draft.id(),"admin","validate")).valid());
      var published=tx.execute(s -> configurations.publish("org-a",draft.id(),"admin","publish"));
      assertEquals("ACTIVE",published.status());
      assertThrows(ResponseStatusException.class,() -> tx.execute(s -> configurations.update("org-a",draft.id(),configurations.defaults(),"admin","edit")));
      var other=tx.execute(s -> configurations.create("org-b",null,"admin","create-b"));
      tx.execute(s -> configurations.validate("org-b",other.id(),"admin","validate-b"));
      tx.execute(s -> configurations.publish("org-b",other.id(),"admin","publish-b"));
      for(var category:repository.master()) for(var parameter:category.parameters()) {
        String producer=switch(category.code()) {
          case "AUTHENTICATION","SESSION" -> "identityos-authentication-trust";
          case "IDENTITY" -> parameter.code().equals("PROFILE")?"identityos-onboarding-trust":"identityos-authentication-trust";
          default -> "identityos-telemetry-trust";
        };
        var event=new TrustSignalRequest("USER","subject","org-a","app","session",parameter.signalType(),"SUCCESS",null,null,Map.of(),OffsetDateTime.now().minusSeconds(1),UUID.randomUUID());
        assertEquals("RECORDED",tx.execute(s -> engine.recordSignal(event,producer)).get("status"));
        assertEquals("DUPLICATE",tx.execute(s -> engine.recordSignal(event,producer)).get("status"));
      }
      var request=new TrustEvaluationRequest("USER","subject","org-a","app","session",Map.of());
      var first=tx.execute(s -> engine.evaluate(request));
      assertEquals(100,first.finalScore());assertEquals("ALLOW",first.decision());assertTrue(first.complete());
      assertEquals(14,jdbc.queryForObject("select count(*) from trust_evaluation_signal where evaluation_id=?",Integer.class,first.evaluationId()));
      assertEquals(first,engine.get(first.evaluationId()));
      engine.latest("org-a","app","subject");assertEquals(1,jdbc.queryForObject("select count(*) from trust_evaluation",Integer.class));
      var isolated=tx.execute(s -> engine.evaluate(new TrustEvaluationRequest("USER","subject","org-b","app","session",Map.of())));
      assertEquals(0,isolated.finalScore());assertEquals("DENY",isolated.decision());
      var sessionIsolated=tx.execute(s -> engine.evaluate(new TrustEvaluationRequest("USER","subject","org-a","app","other-session",Map.of())));
      assertEquals("DENY",sessionIsolated.decision());assertTrue(sessionIsolated.mandatoryFailures().contains("SESSION_VALID_MANDATORY_FAILURE"));
      var revoked=new TrustSignalRequest("USER","subject","org-a","app","session","SESSION_VALID","FAILED",null,null,Map.of(),OffsetDateTime.now(),UUID.randomUUID());
      tx.execute(s -> engine.recordSignal(revoked,"identityos-authentication-trust"));
      var denied=tx.execute(s -> engine.evaluate(request));
      assertTrue(denied.finalScore()>80);assertEquals("DENY",denied.decision());
      var next=tx.execute(s -> configurations.create("org-a",null,"admin","next"));
      tx.execute(s -> configurations.validate("org-a",next.id(),"admin","next-validation"));
      tx.execute(s -> configurations.publish("org-a",next.id(),"admin","next-publish"));
      assertEquals("RETIRED",repository.get("org-a",published.id()).status());
      assertEquals(1,engine.get(first.evaluationId()).configurationVersion());
      assertEquals("ALLOW",engine.get(first.evaluationId()).decision());
      assertEquals(2,repository.active("org-a").version());
    } finally { setup.execute("drop schema "+schema+" cascade"); }
  }
}
