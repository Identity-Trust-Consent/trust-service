package com.identityos.trust_service.framework;

import com.fasterxml.jackson.databind.JsonNode;
import java.time.*;
import java.util.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.*;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.scheduling.annotation.*;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.web.client.RestClient;

/** Transactional local audit is always enabled. Optional central delivery retries with the same event ID. */
@Component
@EnableScheduling
@ConditionalOnProperty(name="trust.audit.delivery-enabled",havingValue="true")
public class TrustAuditDelivery {
  private final TrustConfigurationRepository repository;
  private final RestClient http;
  private final String client,secret,tokenUrl,auditUrl;
  private String token;
  private Instant expires=Instant.EPOCH;
  public TrustAuditDelivery(TrustConfigurationRepository repository,
      @Value("${trust.audit.client-id:identityos-trust-audit}") String client,
      @Value("${trust.audit.client-secret}") String secret,
      @Value("${trust.audit.token-url:http://localhost:8085/realms/identity-os/protocol/openid-connect/token}") String tokenUrl,
      @Value("${trust.audit.url:http://localhost:8086}") String auditUrl) {
    this.repository=repository;this.client=client;this.secret=secret;this.tokenUrl=tokenUrl;this.auditUrl=auditUrl;
    if(secret.isBlank()) throw new IllegalStateException("Trust audit delivery requires a client secret");
    var factory=new SimpleClientHttpRequestFactory();factory.setConnectTimeout(Duration.ofSeconds(2));factory.setReadTimeout(Duration.ofSeconds(3));
    http=RestClient.builder().requestFactory(factory).build();
  }
  private synchronized String token() {
    if(token==null || !expires.isAfter(Instant.now().plusSeconds(30))) {
      var form=new LinkedMultiValueMap<String,String>();form.add("grant_type","client_credentials");
      JsonNode response=http.post().uri(tokenUrl).headers(h -> h.setBasicAuth(client,secret)).contentType(MediaType.APPLICATION_FORM_URLENCODED)
        .body(form).retrieve().body(JsonNode.class);
      if(response==null || !response.hasNonNull("access_token")) throw new IllegalStateException("Audit service token missing");
      token=response.path("access_token").asText();expires=Instant.now().plusSeconds(response.path("expires_in").asLong(60));
    }
    return token;
  }
  @Scheduled(fixedDelayString="${trust.audit.interval-ms:3000}")
  @Transactional
  public void deliver() {
    var pending=repository.jdbc().queryForList("select * from trust_audit_event where delivered_at is null order by created_at limit 25 for update skip locked");
    for(var row:pending) {
      try {
        var event=new LinkedHashMap<String,Object>();
        event.put("primaryKey",row.get("id").toString());event.put("origin","trust-service");event.put("organizationId",row.get("organization_id"));
        event.put("actorUserId",row.get("actor_id"));event.put("action",row.get("action"));event.put("entityId",row.get("entity_id").toString());
        event.put("entityType","TRUST");event.put("status","RECORDED");
        event.put("metadata",Map.of("configurationVersion",Objects.toString(row.get("configuration_version"),""),
          "correlationId",row.get("correlation_id"),"before",row.get("before_value").toString(),"after",row.get("after_value").toString()));
        http.post().uri(auditUrl+"/audits/integration/platform").headers(h -> h.setBearerAuth(token()))
          .contentType(MediaType.APPLICATION_JSON).body(event).retrieve().toBodilessEntity();
        repository.jdbc().update("update trust_audit_event set delivered_at=now(),attempts=attempts+1 where id=?",row.get("id"));
      } catch(RuntimeException failure) {
        token=null;repository.jdbc().update("update trust_audit_event set attempts=attempts+1 where id=?",row.get("id"));
      }
    }
  }
}
