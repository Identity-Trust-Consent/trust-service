package com.identityos.trust_service.service;

import tools.jackson.databind.JsonNode;
import com.identityos.trust_service.dto.TrustEvaluationRequest;
import java.time.*;
import java.util.*;
import org.slf4j.*;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.http.*;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.web.client.*;
import org.springframework.web.server.ResponseStatusException;

/** Read authoritative sources before scoring. Never accept browser verification flags or invented sessions. */
@Component
@EnableConfigurationProperties(EvidenceSettings.class)
public class TrustEvidenceCollector {
  public record Observation(String type,String outcome,OffsetDateTime observedAt,String source,String sessionId) {}
  public record Collected(TrustEvaluationRequest request,List<Observation> observations) {}
  private static final Logger log=LoggerFactory.getLogger(TrustEvidenceCollector.class);
  private static final Map<String,Set<String>> TYPES=Map.of(
    "verification",Set.of("PROFILE_VERIFIED"),
    "authentication",Set.of("MFA_VERIFIED","REAUTHENTICATED"),
    "telemetry",Set.of("DEVICE_RECOGNIZED","DEVICE_POSTURE","DEVICE_SESSION_CONTINUITY","NETWORK_REPUTATION","APPROVED_NETWORK","LOCATION_CHECK","IMPOSSIBLE_TRAVEL_CLEAR","ANONYMOUS_NETWORK_CLEAR","ACTIVITY_CHECK","BASELINE_CHECK"),
    "incidents",Set.of("COMPROMISE_CLEAR","INCIDENTS_CLEAR","ACCOUNT_TAKEOVER_CLEAR","POLICY_VIOLATIONS_CLEAR"));
  private final EvidenceSettings settings;
  private final RestClient http;
  private String token;
  private Instant expires=Instant.EPOCH;
  public TrustEvidenceCollector(EvidenceSettings settings) {
    this.settings=settings;
    var factory=new SimpleClientHttpRequestFactory();
    factory.setConnectTimeout(Duration.ofSeconds(2));factory.setReadTimeout(Duration.ofSeconds(3));
    http=RestClient.builder().requestFactory(factory).build();
  }

  public Collected collect(TrustEvaluationRequest original) {
    var observations=new ArrayList<Observation>();
    TrustEvaluationRequest request=keycloak(original,observations);
    for(var entry:TYPES.entrySet()) {
      var provider=settings.providers()==null?null:settings.providers().get(entry.getKey());
      if(provider!=null && provider.url()!=null && !provider.url().isBlank())
        provider(request,entry.getKey(),entry.getValue(),provider,observations);
    }
    return new Collected(request,List.copyOf(observations));
  }

  private TrustEvaluationRequest keycloak(TrustEvaluationRequest request,List<Observation> result) {
    var kc=settings.keycloak();
    if(kc==null || !kc.enabled()) return request;
    String session=request.sessionId();
    try {
      if(kc.clientSecret()==null || kc.clientSecret().isBlank()) throw new IllegalStateException("Missing evidence-reader credential");
      String bearer=token(kc);
      String base=kc.url().replaceAll("/+$","")+"/admin/realms/{realm}";
      JsonNode user=get(base+"/users/{subject}",bearer,kc.realm(),request.subjectId());
      if(user==null || !request.subjectId().equals(user.path("id").asText())
          || !request.organizationId().equals(attribute(user,"organization_id"))
          || !request.applicationId().equals(attribute(user,"application_id")))
        throw new ResponseStatusException(HttpStatus.FORBIDDEN,"Keycloak identity does not belong to this organisation and application");
      if(!user.path("enabled").isBoolean()) throw new IllegalStateException("Account enabled status unavailable");
      boolean enabled=user.path("enabled").asBoolean();
      long createdAt=user.path("createdTimestamp").asLong(0);
      long minimumAgeMillis=Math.max(0,kc.minimumAccountAgeSeconds())*1000L;
      String accountAge=createdAt>0 && createdAt<=Instant.now().toEpochMilli()
          ? Instant.now().toEpochMilli()-createdAt>=minimumAgeMillis?"SUCCESS":"FAILED":"UNAVAILABLE";
      result.add(observation("ACCOUNT_AGE_ESTABLISHED",accountAge,"keycloak",null));
      // Lock lookup failure is unknown, not evidence that an enabled account is unlocked.
      String account="FAILED";
      if(enabled) {
        try {
          JsonNode lock=get(base+"/attack-detection/brute-force/users/{subject}",bearer,kc.realm(),request.subjectId());
          account=lock!=null && lock.path("disabled").isBoolean()?(lock.path("disabled").asBoolean()?"FAILED":"SUCCESS"):"UNAVAILABLE";
        } catch(RuntimeException failure) { account="UNAVAILABLE"; }
      }
      result.add(observation("ACCOUNT_ACTIVE",account,"keycloak",null));
      try {
        JsonNode sessions=get(base+"/users/{subject}/sessions",bearer,kc.realm(),request.subjectId());
        if(sessions==null || !sessions.isArray()) throw new IllegalStateException("Invalid session response");
        JsonNode realm=get(base,bearer,kc.realm());
        if(realm==null || !realm.path("ssoSessionIdleTimeout").canConvertToInt()
            || !realm.path("ssoSessionMaxLifespan").canConvertToInt()) throw new IllegalStateException("Session expiry policy unavailable");
        JsonNode selected=null; int validApplicationSessions=0;
        for(JsonNode candidate:sessions) {
          if(!request.subjectId().equals(candidate.path("userId").asText()) || !candidate.path("clients").isObject()) continue;
          boolean clientMatches=false;
          for(JsonNode client:candidate.path("clients"))
            if(("identityos-"+request.applicationId()).equals(client.asText()) || kc.hostedClientId().equals(client.asText())) clientMatches=true;
          if(!clientMatches || candidate.path("id").asText().isBlank()) continue;
          long now=Instant.now().toEpochMilli(),start=candidate.path("start").asLong(),last=candidate.path("lastAccess").asLong();
          long idle=realm.path("ssoSessionIdleTimeout").asLong()*1000,max=realm.path("ssoSessionMaxLifespan").asLong()*1000;
          long notBefore=Math.max(realm.path("notBefore").asLong(),user.path("notBefore").asLong())*1000;
          if(start<=0 || last<=0 || start>now || last>now || start<notBefore
              || idle<=0 || max<=0 || now-last>=idle || now-start>=max) continue;
          validApplicationSessions++;
          if(session!=null && !session.equals(candidate.path("id").asText())) continue;
          if(selected==null || candidate.path("start").asLong()>selected.path("start").asLong()) selected=candidate;
        }
        int maximumSessions=Math.max(1,kc.maximumConcurrentSessions());
        result.add(observation("CONCURRENT_SESSIONS_CLEAR",validApplicationSessions<=maximumSessions?"SUCCESS":"FAILED","keycloak",session));
        if(selected!=null) {
          session=selected.path("id").asText();
          result.add(observation("SESSION_VALID",enabled && "SUCCESS".equals(account)?"SUCCESS":account.equals("UNAVAILABLE")?"UNAVAILABLE":"FAILED","keycloak",session));
          long start=selected.path("start").asLong();
          long lastAccess=selected.path("lastAccess").asLong();
          long evaluatedAt=Instant.now().toEpochMilli();
          boolean ageAcceptable=evaluatedAt-start<=Math.max(1,kc.maximumSessionAgeSeconds())*1000L;
          boolean activityFresh=evaluatedAt-lastAccess<=Math.max(1,kc.maximumSessionInactivitySeconds())*1000L;
          result.add(observation("SESSION_AGE_ACCEPTABLE",ageAcceptable?"SUCCESS":"FAILED","keycloak",session));
          result.add(observation("SESSION_ACTIVITY_FRESH",activityFresh?"SUCCESS":"FAILED","keycloak",session));
          // Login freshness is based on authentication time, not the time the admin clicked Evaluate.
          if(start>0 && start<=Instant.now().toEpochMilli())
            result.add(new Observation("LOGIN_SUCCESS","SUCCESS",Instant.ofEpochMilli(start).atOffset(ZoneOffset.UTC),"identityos-keycloak-evidence",session));
        // An administrator's profile evaluation may not have an active session because the
        // user logged out. That is normal, not adverse evidence. Exact-session requests
        // (used by authorization flows) still fail closed when that session is absent.
        } else if(session!=null) result.add(observation("SESSION_VALID","FAILED","keycloak",session));
      } catch(RuntimeException failure) {
        result.add(observation("CONCURRENT_SESSIONS_CLEAR","UNAVAILABLE","keycloak",session));
        result.add(observation("SESSION_AGE_ACCEPTABLE","UNAVAILABLE","keycloak",session));
        result.add(observation("SESSION_ACTIVITY_FRESH","UNAVAILABLE","keycloak",session));
        result.add(observation("SESSION_VALID","UNAVAILABLE","keycloak",session));
        log.warn("Keycloak session evidence unavailable; evaluation will fail closed");
      }
    } catch(ResponseStatusException denied) { throw denied; }
    catch(RestClientResponseException failure) {
      if(failure.getStatusCode().value()==404) throw new ResponseStatusException(HttpStatus.NOT_FOUND,"Canonical Keycloak identity not found");
      token=null;unavailableKeycloak(result,session);
    } catch(RuntimeException failure) {
      token=null;unavailableKeycloak(result,session);
    }
    return new TrustEvaluationRequest(request.subjectType(),request.subjectId(),request.organizationId(),request.applicationId(),session,request.context());
  }

  private void unavailableKeycloak(List<Observation> result,String session) {
    result.add(observation("ACCOUNT_ACTIVE","UNAVAILABLE","keycloak",null));
    result.add(observation("ACCOUNT_AGE_ESTABLISHED","UNAVAILABLE","keycloak",null));
    result.add(observation("CONCURRENT_SESSIONS_CLEAR","UNAVAILABLE","keycloak",session));
    result.add(observation("SESSION_AGE_ACCEPTABLE","UNAVAILABLE","keycloak",session));
    result.add(observation("SESSION_ACTIVITY_FRESH","UNAVAILABLE","keycloak",session));
    result.add(observation("SESSION_VALID","UNAVAILABLE","keycloak",session));
    log.warn("Keycloak account/session evidence unavailable; check evidence-reader configuration and permissions");
  }
  private static String attribute(JsonNode user,String name) { return user.path("attributes").path(name).path(0).asText(); }
  private JsonNode get(String url,String bearer,Object... variables) {
    return http.get().uri(url,variables).headers(h->h.setBearerAuth(bearer)).retrieve().body(JsonNode.class);
  }
  private synchronized String token(EvidenceSettings.Keycloak kc) {
    if(token==null || !expires.isAfter(Instant.now().plusSeconds(30))) {
      var form=new LinkedMultiValueMap<String,String>();form.add("grant_type","client_credentials");
      JsonNode response=http.post().uri(kc.url().replaceAll("/+$","")+"/realms/{realm}/protocol/openid-connect/token",kc.realm())
        .headers(h->h.setBasicAuth(kc.clientId(),kc.clientSecret())).contentType(MediaType.APPLICATION_FORM_URLENCODED)
        .body(form).retrieve().body(JsonNode.class);
      if(response==null || response.path("access_token").asText().isBlank()) throw new IllegalStateException("Evidence token missing");
      token=response.path("access_token").asText();expires=Instant.now().plusSeconds(response.path("expires_in").asLong(60));
    }
    return token;
  }

  private void provider(TrustEvaluationRequest request,String name,Set<String> allowed,EvidenceSettings.Provider provider,List<Observation> result) {
    try {
      if(provider.token()==null || provider.token().isBlank()) throw new IllegalStateException("Evidence provider credential required");
      // URLs/credentials come only from server configuration; responses must echo the exact identity and session.
      JsonNode response=http.post().uri(provider.url()).headers(h->h.setBearerAuth(provider.token()))
        .contentType(MediaType.APPLICATION_JSON).body(request).retrieve().body(JsonNode.class);
      if(response==null || !request.organizationId().equals(response.path("organizationId").asText())
          || !request.applicationId().equals(response.path("applicationId").asText())
          || !request.subjectId().equals(response.path("subjectId").asText())
          || !Objects.equals(request.sessionId(),response.path("sessionId").isTextual()?response.path("sessionId").asText():null)
          || !response.path("signals").isArray() || response.path("signals").size()>allowed.size())
        throw new IllegalStateException("Evidence response context mismatch");
      var batch=new ArrayList<Observation>();var seen=new HashSet<String>();
      for(JsonNode signal:response.path("signals")) {
        String type=signal.path("signalType").asText(),outcome=signal.path("outcome").asText();
        if(!allowed.contains(type) || !seen.add(type) || !Set.of("SUCCESS","FAILED","UNAVAILABLE").contains(outcome))
          throw new IllegalStateException("Invalid evidence signal");
        OffsetDateTime observed=OffsetDateTime.parse(signal.path("occurredAt").asText());
        if(observed.isAfter(OffsetDateTime.now())) throw new IllegalStateException("Future evidence timestamp");
        batch.add(new Observation(type,outcome,observed,"identityos-evidence-"+name,request.sessionId()));
      }
      for(String type:allowed) if(!seen.contains(type)) batch.add(observation(type,"UNAVAILABLE","evidence-"+name,request.sessionId()));
      result.addAll(batch);
    } catch(RuntimeException failure) {
      for(String type:allowed) result.add(observation(type,"UNAVAILABLE","evidence-"+name,request.sessionId()));
      log.warn("Trust {} evidence provider unavailable or returned invalid evidence",name);
    }
  }
  private static Observation observation(String type,String outcome,String source,String session) {
    return new Observation(type,outcome,OffsetDateTime.now(),"identityos-"+source+(source.equals("keycloak")?"-evidence":""),session);
  }
}
