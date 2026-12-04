package com.identityos.trust_service.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** A provisioned credential proves possession of a browser secret, not physical hardware. */
@Service
public class ManagedDeviceService {
  private final JdbcTemplate db;
  private final SecureRandom random = new SecureRandom();
  public ManagedDeviceService(JdbcTemplate db) { this.db = db; }
  public record Provisioned(UUID id, String credential) {}
  public record Observation(boolean recognized, String continuity, long browserCount) {}

  @Transactional
  public Provisioned provision(String org, String app, String subject, String name, String actor) {
    require(org); require(app); require(subject); require(actor); require(name);
    if(name.length()>150) throw new IllegalArgumentException("Device name is too long");
    byte[] secret = new byte[32]; random.nextBytes(secret);
    String credential = Base64.getUrlEncoder().withoutPadding().encodeToString(secret);
    UUID id = UUID.randomUUID();
    db.update("insert into managed_device_inventory(id,organization_id,application_id,subject_id,display_name,credential_hash,status,created_by,enrolled_at) values (?,?,?,?,?,?,'ACTIVE',?,now())",
        id,org,app,subject,name,hash(credential),actor);
    return new Provisioned(id, credential);
  }

  @Transactional
  public Observation observe(String org, String app, String subject, String session, String marker, String credential) {
    require(org); require(app); require(subject); require(session);
    if(marker==null || !marker.matches("[A-Za-z0-9_-]{43}")) throw new IllegalArgumentException("Invalid browser marker");
    UUID managed=null;
    if(credential!=null && credential.matches("[A-Za-z0-9_-]{43}")) {
      var rows=db.query("select id from managed_device_inventory where organization_id=? and application_id=? and subject_id=? and credential_hash=? and status='ACTIVE'",
          (rs,n)->rs.getObject(1,UUID.class),org,app,subject,hash(credential));
      if(!rows.isEmpty()) managed=rows.get(0);
    }
    db.update("insert into managed_device_observation(id,organization_id,application_id,subject_id,session_id,browser_marker_hash,managed_device_id) values(?,?,?,?,?,?,?)",
        UUID.randomUUID(),org,app,subject,session,hash(marker),managed);
    Long count=db.queryForObject("select count(distinct browser_marker_hash) from managed_device_observation where organization_id=? and application_id=? and subject_id=? and observed_at >= now() - interval '24 hours'",
        Long.class,org,app,subject);
    long total=count==null?0:count;
    return new Observation(managed!=null,total>2?"FAILED":"SUCCESS",total);
  }

  private static void require(String value) { if(value==null || value.isBlank()) throw new IllegalArgumentException("Missing device context"); }
  private static byte[] hash(String value) {
    try { return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.US_ASCII)); }
    catch(java.security.NoSuchAlgorithmException ex) { throw new IllegalStateException(ex); }
  }
}
