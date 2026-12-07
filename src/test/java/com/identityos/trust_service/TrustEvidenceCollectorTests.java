package com.identityos.trust_service;

import static org.junit.jupiter.api.Assertions.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.identityos.trust_service.dto.TrustEvaluationRequest;
import com.identityos.trust_service.service.*;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.*;
import org.springframework.web.server.ResponseStatusException;

class TrustEvidenceCollectorTests {
  private final ObjectMapper mapper=new ObjectMapper();
  private HttpServer server;
  private String base;
  private boolean enabled=true,locked=false;
  private String org="org",sessions="[]",provider="{}";
  private int accountStatus=200,lockStatus=200,sessionStatus=200;
  private long idle=1800,max=36000,notBefore=0;
  private long createdTimestamp=Instant.now().minus(Duration.ofDays(2)).toEpochMilli();
  private int tokenRequests;
  private final List<String> authorizations=new ArrayList<>();
  @BeforeEach void start() throws Exception {
    server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
    base="http://127.0.0.1:"+server.getAddress().getPort();
    server.createContext("/",exchange->{
      authorizations.add(exchange.getRequestHeaders().getFirst("Authorization"));
      String path=exchange.getRequestURI().getPath(),body;int status=200;
      if(path.endsWith("/token")) { tokenRequests++;body="{\"access_token\":\"reader-token\",\"expires_in\":300}"; }
      else if(path.equals("/evidence")) {
        assertEquals("Bearer provider-token",exchange.getRequestHeaders().getFirst("Authorization"));
        var input=mapper.readTree(exchange.getRequestBody());assertEquals("subject",input.path("subjectId").asText());body=provider;
      }
      else if(path.contains("attack-detection")) { body="{\"disabled\":"+locked+"}";status=lockStatus; }
      else if(path.endsWith("/sessions")) { body=sessions;status=sessionStatus; }
      else if(path.endsWith("/users/subject")) {
        status=accountStatus;body=mapper.writeValueAsString(Map.of("id","subject","enabled",enabled,"notBefore",notBefore,"createdTimestamp",createdTimestamp,
          "attributes",Map.of("organization_id",List.of(org),"application_id",List.of("app"))));
      } else body=mapper.writeValueAsString(Map.of("ssoSessionIdleTimeout",idle,"ssoSessionMaxLifespan",max,"notBefore",notBefore));
      byte[] bytes=body.getBytes(StandardCharsets.UTF_8);exchange.getResponseHeaders().add("Content-Type","application/json");
      exchange.sendResponseHeaders(status,bytes.length);exchange.getResponseBody().write(bytes);exchange.close();
    });server.start();
  }
  @AfterEach void stop() { server.stop(0); }
  private TrustEvidenceCollector collector(Map<String,EvidenceSettings.Provider> providers) {
    return new TrustEvidenceCollector(new EvidenceSettings(new EvidenceSettings.Keycloak(true,base,"realm","reader","secret","identity-os-app-users"),providers));
  }
  private TrustEvaluationRequest request(String sid) { return new TrustEvaluationRequest("USER","subject","org","app",sid,Map.of()); }
  private Map<String,Object> session(String sid,String client,long start,long last) {
    return Map.of("id",sid,"userId","subject","start",start,"lastAccess",last,"clients",Map.of("client-uuid",client));
  }
  private String outcome(TrustEvidenceCollector.Collected result,String type) {
    return result.observations().stream().filter(o->o.type().equals(type)).reduce((a,b)->b).orElseThrow().outcome();
  }
  @Test void resolvesLatestApplicationSessionAndPreservesAuthenticationTime() throws Exception {
    long now=Instant.now().toEpochMilli();
    sessions=mapper.writeValueAsString(List.of(session("old","identity-os-app-users",now-20000,now),
      session("current","identityos-app",now-10000,now),session("wrong-client","identityos-other",now-1000,now)));
    var collector=collector(Map.of());var result=collector.collect(request(null));
    assertEquals("current",result.request().sessionId());assertEquals("SUCCESS",outcome(result,"ACCOUNT_ACTIVE"));
    assertEquals("SUCCESS",outcome(result,"ACCOUNT_AGE_ESTABLISHED"));
    assertEquals("SUCCESS",outcome(result,"SESSION_VALID"));assertEquals("SUCCESS",outcome(result,"LOGIN_SUCCESS"));
    assertEquals("SUCCESS",outcome(result,"CONCURRENT_SESSIONS_CLEAR"));
    assertEquals("SUCCESS",outcome(result,"SESSION_AGE_ACCEPTABLE"));
    assertEquals("SUCCESS",outcome(result,"SESSION_ACTIVITY_FRESH"));
    assertEquals(now-10000,result.observations().stream().filter(o->o.type().equals("LOGIN_SUCCESS")).findFirst().orElseThrow().observedAt().toInstant().toEpochMilli());
    collector.collect(request("current"));assertEquals(1,tokenRequests);
    assertTrue(authorizations.contains("Bearer reader-token"));
  }
  @Test void neverSubstitutesAnotherSessionForARevokedSession() throws Exception {
    long now=Instant.now().toEpochMilli();sessions=mapper.writeValueAsString(List.of(session("other-active","identityos-app",now-10000,now)));
    var result=collector(Map.of()).collect(request("revoked"));
    assertEquals("revoked",result.request().sessionId());assertEquals("FAILED",outcome(result,"SESSION_VALID"));
    assertEquals("FAILED",outcome(result,"LOGIN_SUCCESS"));
    assertEquals("FAILED",outcome(result,"MFA_VERIFIED"));
  }
  @Test void profileWithoutAnyActiveSessionShowsFailedSessionValidity() throws Exception {
    sessions="[]";
    var result=collector(Map.of()).collect(request(null));
    assertNull(result.request().sessionId());
    assertEquals("FAILED",outcome(result,"SESSION_VALID"));
  }
  @Test void failsTheConcurrentSessionCheckAboveTheConfiguredLimit() throws Exception {
    long now=Instant.now().toEpochMilli();sessions=mapper.writeValueAsString(List.of(
      session("one","identityos-app",now-40000,now),session("two","identityos-app",now-30000,now),
      session("three","identityos-app",now-20000,now),session("four","identityos-app",now-10000,now)));
    assertEquals("FAILED",outcome(collector(Map.of()).collect(request(null)),"CONCURRENT_SESSIONS_CLEAR"));
  }
  @Test void detectsOldAndInactiveButStillRealmValidSessions() throws Exception {
    long now=Instant.now().toEpochMilli();
    sessions=mapper.writeValueAsString(List.of(session("old","identityos-app",now-Duration.ofHours(9).toMillis(),now)));
    var old=collector(Map.of()).collect(request("old"));
    assertEquals("SUCCESS",outcome(old,"SESSION_VALID"));
    assertEquals("FAILED",outcome(old,"SESSION_AGE_ACCEPTABLE"));
    sessions=mapper.writeValueAsString(List.of(session("inactive","identityos-app",now-10000,now-Duration.ofMinutes(16).toMillis())));
    var inactive=collector(Map.of()).collect(request("inactive"));
    assertEquals("SUCCESS",outcome(inactive,"SESSION_VALID"));
    assertEquals("FAILED",outcome(inactive,"SESSION_ACTIVITY_FRESH"));
  }
  @Test void loggedOutProfileFailsLoginAndMfaChecks() throws Exception {
    sessions="[]";
    var result=collector(Map.of()).collect(request(null));
    assertEquals("SUCCESS",outcome(result,"ACCOUNT_ACTIVE"));
    assertEquals("FAILED",outcome(result,"SESSION_VALID"));
    assertEquals("FAILED",outcome(result,"LOGIN_SUCCESS"));
    assertEquals("FAILED",outcome(result,"MFA_VERIFIED"));
  }
  @Test void disabledAndLockedAccountsFailEvenWithAnExistingSession() throws Exception {
    long now=Instant.now().toEpochMilli();sessions=mapper.writeValueAsString(List.of(session("s","identityos-app",now-10000,now)));
    enabled=false;var disabled=collector(Map.of()).collect(request("s"));
    assertEquals("FAILED",outcome(disabled,"ACCOUNT_ACTIVE"));assertEquals("FAILED",outcome(disabled,"SESSION_VALID"));
    enabled=true;locked=true;var lockedResult=collector(Map.of()).collect(request("s"));
    assertEquals("FAILED",outcome(lockedResult,"ACCOUNT_ACTIVE"));assertEquals("FAILED",outcome(lockedResult,"SESSION_VALID"));
  }
  @Test void rejectsIdleExpiredMaxExpiredFutureAndNotBeforeInvalidatedSessions() throws Exception {
    long now=Instant.now().toEpochMilli();var collector=collector(Map.of());
    for(var fixture:List.of(session("s","identityos-app",now-1900000,now-1900000),
        session("s","identityos-app",now-37000000,now),session("s","identityos-app",now+60000,now))) {
      sessions=mapper.writeValueAsString(List.of(fixture));assertEquals("FAILED",outcome(collector.collect(request("s")),"SESSION_VALID"));
    }
    sessions=mapper.writeValueAsString(List.of(session("s","identityos-app",now-10000,now)));notBefore=now/1000;
    assertEquals("FAILED",outcome(collector.collect(request("s")),"SESSION_VALID"));
  }
  @Test void tenantMismatchIsRejectedBeforeEvidenceIsAccepted() {
    org="another-org";var failure=assertThrows(ResponseStatusException.class,()->collector(Map.of()).collect(request("s")));
    assertEquals(403,failure.getStatusCode().value());
  }
  @Test void unavailableAccountAndSessionChecksNeverBecomeSuccess() {
    accountStatus=503;var result=collector(Map.of()).collect(request("s"));
    assertEquals("UNAVAILABLE",outcome(result,"ACCOUNT_ACTIVE"));assertEquals("UNAVAILABLE",outcome(result,"SESSION_VALID"));
    assertEquals("UNAVAILABLE",outcome(result,"ACCOUNT_AGE_ESTABLISHED"));
    accountStatus=200;lockStatus=403;result=collector(Map.of()).collect(request("s"));assertEquals("UNAVAILABLE",outcome(result,"ACCOUNT_ACTIVE"));
    lockStatus=200;sessionStatus=503;result=collector(Map.of()).collect(request("s"));
    assertEquals("SUCCESS",outcome(result,"ACCOUNT_ACTIVE"));assertEquals("UNAVAILABLE",outcome(result,"SESSION_VALID"));
  }
  @Test void providerEvidenceRequiresExactContextAndHonorsOriginalTimestamp() throws Exception {
    var providerSettings=Map.of("incidents",new EvidenceSettings.Provider(base+"/evidence","provider-token"));
    var collector=collector(providerSettings);OffsetDateTime time=OffsetDateTime.now().minusSeconds(600);
    provider=mapper.writeValueAsString(Map.of("organizationId","org","applicationId","app","subjectId","subject","sessionId","s",
      "signals",List.of(Map.of("signalType","COMPROMISE_CLEAR","outcome","SUCCESS","occurredAt",time.toString()))));
    var result=collector.collect(request("s"));assertEquals("SUCCESS",outcome(result,"COMPROMISE_CLEAR"));
    assertEquals(time,result.observations().stream().filter(o->o.type().equals("COMPROMISE_CLEAR")).findFirst().orElseThrow().observedAt());
    assertEquals("UNAVAILABLE",outcome(result,"INCIDENTS_CLEAR"));
    provider=provider.replace("\"subject\"","\"wrong-subject\"");
    assertEquals("UNAVAILABLE",outcome(collector.collect(request("s")),"COMPROMISE_CLEAR"));
  }
  @Test void invalidOrFutureProviderSignalsDiscardTheWholeBatch() throws Exception {
    var collector=collector(Map.of("incidents",new EvidenceSettings.Provider(base+"/evidence","provider-token")));
    for(String type:List.of("ACCOUNT_ACTIVE","COMPROMISE_CLEAR")) {
      provider=mapper.writeValueAsString(Map.of("organizationId","org","applicationId","app","subjectId","subject","sessionId","s",
        "signals",List.of(Map.of("signalType",type,"outcome","SUCCESS","occurredAt",OffsetDateTime.now().plusMinutes(1).toString()))));
      assertEquals("UNAVAILABLE",outcome(collector.collect(request("s")),"COMPROMISE_CLEAR"));
    }
  }
  @Test void springBindsReaderAndProviderConfiguration() {
    new org.springframework.boot.test.context.runner.ApplicationContextRunner()
      .withUserConfiguration(TrustEvidenceCollector.class)
      .withPropertyValues("trust.evidence.keycloak.enabled=true","trust.evidence.keycloak.url="+base,
        "trust.evidence.keycloak.realm=realm","trust.evidence.keycloak.client-id=reader",
        "trust.evidence.keycloak.client-secret=test-secret","trust.evidence.keycloak.hosted-client-id=identity-os-app-users",
        "trust.evidence.keycloak.maximum-concurrent-sessions=3","trust.evidence.keycloak.minimum-account-age-seconds=86400",
        "trust.evidence.keycloak.maximum-session-age-seconds=28800","trust.evidence.keycloak.maximum-session-inactivity-seconds=900",
        "trust.evidence.providers.incidents.url="+base+"/evidence","trust.evidence.providers.incidents.token=provider-token")
      .run(context->{
        assertNull(context.getStartupFailure());
        var bound=context.getBean(EvidenceSettings.class);
        assertEquals("reader",bound.keycloak().clientId());assertEquals("identity-os-app-users",bound.keycloak().hostedClientId());
        assertEquals(base+"/evidence",bound.providers().get("incidents").url());
        assertNotNull(context.getBean(TrustEvidenceCollector.class));
      });
  }
}
