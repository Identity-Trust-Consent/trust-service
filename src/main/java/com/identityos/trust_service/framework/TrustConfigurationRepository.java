package com.identityos.trust_service.framework;

import static com.identityos.trust_service.framework.TrustModel.*;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import java.sql.*;
import java.time.OffsetDateTime;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

@Repository
public class TrustConfigurationRepository {
  private final JdbcTemplate jdbc;
  private final ObjectMapper mapper = new ObjectMapper().findAndRegisterModules()
    .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)
    .disable(DeserializationFeature.ADJUST_DATES_TO_CONTEXT_TIME_ZONE);
  public TrustConfigurationRepository(JdbcTemplate jdbc) { this.jdbc=jdbc; }
  public JdbcTemplate jdbc() { return jdbc; }
  public String json(Object value) {
    try { return mapper.writeValueAsString(value); }
    catch (JsonProcessingException ex) { throw new IllegalArgumentException("Invalid trust data",ex); }
  }
  public <T> T read(String value,Class<T> type) {
    try { return mapper.readValue(value,type); }
    catch (JsonProcessingException ex) { throw new IllegalStateException("Invalid stored trust data",ex); }
  }
  public List<Category> master() {
    return jdbc.query("select * from trust_category_master where status='ACTIVE' order by display_order",(rs,n) ->
      new Category(rs.getString("code"),rs.getString("name"),rs.getString("description"),rs.getBigDecimal("default_weight"),
        jdbc.query("select * from trust_subcategory_master where category_code=? and status='ACTIVE' order by code",(p,i) ->
          new Parameter(p.getString("code"),p.getString("name"),p.getString("description"),p.getString("signal_type"),
            p.getString("scoring_rule"),p.getString("rule_version"),p.getString("data_source"),p.getBoolean("mandatory_flag"),
            p.getBoolean("default_enabled"),p.getBigDecimal("default_weight"),p.getLong("freshness_seconds"),
            p.getString("missing_data_policy"),p.getString("severity")),rs.getString("code"))));
  }
  public void lock(String org) {
    jdbc.update("insert into trust_configuration_lock(organization_id) values (?) on conflict do nothing",org);
    jdbc.queryForObject("select organization_id from trust_configuration_lock where organization_id=? for update",String.class,org);
  }
  public List<Configuration> list(String org) {
    return jdbc.query("select * from org_trust_configuration where organization_id=? order by version desc",this::configuration,org);
  }
  public Configuration get(String org,UUID id) {
    return jdbc.query("select * from org_trust_configuration where organization_id=? and id=?",this::configuration,org,id)
      .stream().findFirst().orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND,"Trust configuration not found"));
  }
  public Configuration active(String org) {
    return jdbc.query("select * from org_trust_configuration where organization_id=? and status='ACTIVE'",this::configuration,org)
      .stream().findFirst().orElseThrow(() -> new ResponseStatusException(HttpStatus.CONFLICT,"Publish a trust configuration for this organisation first"));
  }
  private Configuration configuration(ResultSet r,int row) throws SQLException {
    UUID id=r.getObject("id",UUID.class);
    var categories=jdbc.query("select * from org_trust_category_config where configuration_id=? order by category_code",(c,n) ->
      new CategoryConfig(c.getString("category_code"),c.getBoolean("enabled"),c.getBigDecimal("weight_percentage"),
        jdbc.query("""
          select p.* from org_trust_subcategory_config p join trust_subcategory_master m on m.code=p.subcategory_code
          where p.configuration_id=? and m.category_code=? order by p.subcategory_code
          """,(p,i) -> new ParameterConfig(p.getString("subcategory_code"),p.getBoolean("enabled"),
          p.getBigDecimal("weight_percentage"),p.getString("missing_data_policy"),p.getLong("freshness_window")),id,c.getString("category_code"))),id);
    return new Configuration(id,r.getString("organization_id"),r.getLong("version"),r.getString("status"),
      read(r.getString("threshold_config"),Thresholds.class),categories,r.getString("created_by"),r.getString("published_by"),
      r.getObject("created_at",OffsetDateTime.class),r.getObject("published_at",OffsetDateTime.class));
  }
  public void saveDraft(String org,UUID id,Draft draft,String actor) {
    if(id==null) throw new IllegalArgumentException("Configuration ID required");
    int updated=jdbc.update("update org_trust_configuration set threshold_config=?::jsonb,status='DRAFT' where id=? and organization_id=? and status in ('DRAFT','VALIDATED')",
      json(draft.thresholds()),id,org);
    if(updated==0) {
      long version=jdbc.queryForObject("select coalesce(max(version),0)+1 from org_trust_configuration where organization_id=?",Long.class,org);
      jdbc.update("insert into org_trust_configuration(id,organization_id,version,status,threshold_config,created_by) values (?,?,?,'DRAFT',?::jsonb,?)",
        id,org,version,json(draft.thresholds()),actor);
    }
    jdbc.update("delete from org_trust_subcategory_config where configuration_id=?",id);
    jdbc.update("delete from org_trust_category_config where configuration_id=?",id);
    for(var c:draft.categories()) {
      jdbc.update("insert into org_trust_category_config values (?,?,?,?)",id,c.code(),c.enabled(),c.weight());
      for(var p:c.parameters()) jdbc.update("insert into org_trust_subcategory_config values (?,?,?,?,?,?)",
        id,p.code(),p.enabled(),p.weight(),p.missingDataPolicy(),p.freshnessSeconds());
    }
  }
  public void audit(String org,String actor,String action,UUID id,Long version,Object before,Object after,String correlation) {
    jdbc.update("""
      insert into trust_audit_event(organization_id,actor_id,action,entity_id,configuration_version,before_value,after_value,correlation_id)
      values (?,?,?,?,?,?::jsonb,?::jsonb,?)
      """,org,actor,action,id,version,json(before),json(after),correlation);
  }
}
