package com.identityos.trust_service.framework;

import java.util.*;
import org.springframework.http.HttpStatus;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

@Component
public class TrustAccess {
  public boolean platform(Jwt jwt) { return roles(jwt).contains("PLATFORM_ADMIN"); }
  public Set<String> roles(Jwt jwt) {
    if(jwt==null) return Set.of();var realm=jwt.getClaimAsMap("realm_access");
    if(realm==null || !(realm.get("roles") instanceof Collection<?> values)) return Set.of();
    var roles=new HashSet<String>();values.forEach(v -> roles.add(v.toString()));return roles;
  }
  public void admin(Jwt jwt,String org) {
    if(platform(jwt)) return;
    if(!roles(jwt).contains("ORGANISATION_ADMIN") || !Objects.equals(org,jwt.getClaimAsString("organization_id"))) denied();
  }
  public void subject(Jwt jwt,String org,String app,String subject) {
    if(platform(jwt)) return;
    if(!Objects.equals(org,jwt.getClaimAsString("organization_id"))) denied();
    if(roles(jwt).contains("ORGANISATION_ADMIN")) return;
    if(applicationAdmin(jwt,org,app)) return;
    if(!Objects.equals(app,jwt.getClaimAsString("application_id")) || !Objects.equals(subject,jwt.getSubject())) denied();
  }
  /** An application administrator is limited to the application and organisation in its token. */
  public boolean applicationAdmin(Jwt jwt,String org,String app) {
    return roles(jwt).contains("APPLICATION_SUPER_ADMIN")
        && Objects.equals(org,jwt.getClaimAsString("organization_id"))
        && Objects.equals(app,jwt.getClaimAsString("application_id"));
  }
  public void internal(Jwt jwt,String org,String app) {
    String scope=Objects.toString(jwt.getClaimAsString("scope"),"");
    if(!Arrays.asList(scope.split(" ")).contains("identityos:internal")) denied();
    if(jwt.getAudience()==null || !jwt.getAudience().contains("identity-os-services")) denied();
    // Only dedicated platform producers can submit security evidence. Application service clients cannot mint it.
    if(!Set.of("identityos-onboarding-trust","identityos-authentication-trust","identityos-telemetry-trust").contains(Objects.toString(jwt.getClaimAsString("azp"),""))) denied();
    String tenant=jwt.getClaimAsString("organization_id");
    if(tenant!=null && !tenant.equals(org)) denied();
    String application=jwt.getClaimAsString("application_id");
    if(application!=null && !application.equals(app)) denied();
  }
  public void integration(Jwt jwt) {
    String app=jwt.getClaimAsString("application_id"),org=jwt.getClaimAsString("organization_id");
    if(app==null || org==null || !("identityos-"+app+"-service").equals(jwt.getClaimAsString("azp"))
        || jwt.getAudience()==null || !jwt.getAudience().contains("identity-os-services")) denied();
  }
  public static void denied() { throw new ResponseStatusException(HttpStatus.FORBIDDEN,"Trust operation is not permitted for this identity or organisation"); }
}
