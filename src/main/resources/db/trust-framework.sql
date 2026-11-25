-- Idempotent additive PostgreSQL migration. Run against trustdb, not the identity database.
create extension if not exists pgcrypto;

create table if not exists trust_category_master (
  code varchar(100) primary key, name varchar(200) not null, description text not null,
  default_weight numeric(7,4) not null check(default_weight between 0 and 100),
  display_order integer not null, status varchar(20) not null default 'ACTIVE',
  created_at timestamptz not null default now(), updated_at timestamptz not null default now()
);
create table if not exists trust_subcategory_master (
  code varchar(100) primary key, category_code varchar(100) not null references trust_category_master(code),
  name varchar(200) not null, description text not null, signal_type varchar(128) not null,
  scoring_rule varchar(100) not null, rule_version varchar(50) not null default '1',
  data_source varchar(200) not null, mandatory_flag boolean not null default false,
  default_enabled boolean not null default true,
  default_weight numeric(7,4) not null check(default_weight between 0 and 100),
  freshness_seconds bigint not null check(freshness_seconds > 0),
  missing_data_policy varchar(30) not null check(missing_data_policy in ('INCOMPLETE','NEUTRAL','EXCLUDE','FAIL_SAFE')),
  severity varchar(20) not null default 'MEDIUM', status varchar(20) not null default 'ACTIVE'
);
create table if not exists org_trust_configuration (
  id uuid primary key default gen_random_uuid(), organization_id varchar(128) not null,
  version bigint not null, status varchar(20) not null check(status in ('DRAFT','VALIDATED','ACTIVE','RETIRED')),
  threshold_config jsonb not null, created_by varchar(256) not null, published_by varchar(256),
  created_at timestamptz not null default now(), published_at timestamptz,
  unique(organization_id,version), unique(id,organization_id)
);
create unique index if not exists idx_trust_one_active on org_trust_configuration(organization_id) where status='ACTIVE';
create table if not exists org_trust_category_config (
  configuration_id uuid not null references org_trust_configuration(id),
  category_code varchar(100) not null references trust_category_master(code), enabled boolean not null,
  weight_percentage numeric(7,4) not null check(weight_percentage between 0 and 100),
  primary key(configuration_id,category_code)
);
create table if not exists org_trust_subcategory_config (
  configuration_id uuid not null references org_trust_configuration(id),
  subcategory_code varchar(100) not null references trust_subcategory_master(code), enabled boolean not null,
  weight_percentage numeric(7,4) not null check(weight_percentage between 0 and 100),
  missing_data_policy varchar(30) not null, freshness_window bigint not null check(freshness_window>0),
  primary key(configuration_id,subcategory_code)
);
create table if not exists trust_evaluation (
  id uuid primary key, organization_id varchar(128) not null, subject_type varchar(64) not null,
  subject_id varchar(256) not null, application_id varchar(128) not null, session_id varchar(128),
  configuration_id uuid not null, configuration_version bigint not null, score numeric(7,4) not null,
  outcome varchar(64) not null, complete boolean not null, reason_codes jsonb not null,
  mandatory_failures jsonb not null, configuration_snapshot jsonb not null, result jsonb not null,
  evaluated_at timestamptz not null default now(),
  foreign key(configuration_id,organization_id) references org_trust_configuration(id,organization_id)
);
create index if not exists idx_trust_evaluation_scope on trust_evaluation(organization_id,application_id,subject_id,evaluated_at desc);
create table if not exists trust_evaluation_signal (
  id uuid primary key default gen_random_uuid(), evaluation_id uuid not null references trust_evaluation(id),
  category_code varchar(100) not null, subcategory_code varchar(100) not null,
  raw_outcome varchar(100), normalised_score numeric(7,4), signal_status varchar(30) not null,
  reason_code varchar(200) not null, observed_at timestamptz, evidence jsonb not null
);
create table if not exists trust_configuration_lock (organization_id varchar(128) primary key);
create table if not exists trust_audit_event (
  id uuid primary key default gen_random_uuid(), organization_id varchar(128) not null,
  actor_id varchar(256) not null, action varchar(100) not null, entity_id uuid not null,
  configuration_version bigint, before_value jsonb, after_value jsonb,
  correlation_id varchar(128) not null, created_at timestamptz not null default now(),
  delivered_at timestamptz, attempts integer not null default 0
);
create index if not exists idx_trust_audit_pending on trust_audit_event(created_at) where delivered_at is null;

-- Platform baseline: illustrative weights, with no optimistic fallback for missing evidence.
insert into trust_category_master(code,name,description,default_weight,display_order) values
 ('AUTHENTICATION','Authentication Trust','Strength and result of authentication',25,1),
 ('DEVICE','Device Trust','Device recognition and posture',15,2),
 ('NETWORK','Network and Location Trust','Connection source and location',10,3),
 ('SESSION','Session Trust','Current session validity and recent authentication',15,4),
 ('BEHAVIOUR','Behaviour and Activity Trust','Activity and established behavioural baseline',15,5),
 ('IDENTITY','Identity and Account Trust','Account lifecycle and verified profile',10,6),
 ('SECURITY','Security Risk and Incident History','Confirmed compromise and active incidents',10,7)
on conflict(code) do nothing;
insert into trust_subcategory_master(code,category_code,name,description,signal_type,scoring_rule,data_source,mandatory_flag,default_weight,freshness_seconds,missing_data_policy,severity) values
 ('AUTH_RESULT','AUTHENTICATION','Authentication result','Successful current authentication','LOGIN_SUCCESS','BINARY','identity-provider',false,50,3600,'INCOMPLETE','HIGH'),
 ('MFA','AUTHENTICATION','MFA verification','MFA actually verified; enrollment alone is insufficient','MFA_VERIFIED','BINARY','identity-provider',false,50,3600,'INCOMPLETE','HIGH'),
 ('DEVICE_KNOWN','DEVICE','Device recognition','Verified device recognition result','DEVICE_RECOGNIZED','BINARY','device-provider',false,40,86400,'INCOMPLETE','MEDIUM'),
 ('DEVICE_POSTURE','DEVICE','Device posture','Current device posture policy result','DEVICE_POSTURE','BINARY','device-provider',false,40,3600,'INCOMPLETE','HIGH'),
 ('DEVICE_CONTINUITY','DEVICE','Device continuity','No verified device change during the active application session','DEVICE_SESSION_CONTINUITY','BINARY','device-provider',false,20,3600,'INCOMPLETE','HIGH'),
 ('NETWORK_REPUTATION','NETWORK','IP reputation','Reputation of the connection source IP address','NETWORK_REPUTATION','BINARY','network-provider',false,30,900,'INCOMPLETE','HIGH'),
 ('APPROVED_NETWORK','NETWORK','Approved network or organisation VPN','Whether the connection uses an approved corporate network or VPN','APPROVED_NETWORK','BINARY','network-provider',false,20,900,'INCOMPLETE','MEDIUM'),
 ('LOCATION','NETWORK','Unusual location','Location plausibility relative to the user’s recent activity','LOCATION_CHECK','BINARY','network-provider',false,20,900,'INCOMPLETE','MEDIUM'),
 ('IMPOSSIBLE_TRAVEL','NETWORK','Implausible location change','Whether travel between recent locations is physically implausible','IMPOSSIBLE_TRAVEL_CLEAR','BINARY','network-provider',false,20,900,'INCOMPLETE','HIGH'),
 ('ANONYMOUS_NETWORK','NETWORK','Anonymous proxy or Tor detection','Whether the connection avoids known anonymous proxy and Tor exit-node indicators','ANONYMOUS_NETWORK_CLEAR','BINARY','network-provider',false,10,900,'INCOMPLETE','HIGH'),
 ('SESSION_VALID','SESSION','Session validity','Authoritative current session validity, expiry and revocation check','SESSION_VALID','BINARY','session-provider',true,35,300,'FAIL_SAFE','CRITICAL'),
 ('REAUTH','SESSION','Recent re-authentication','Recent re-authentication result','REAUTHENTICATED','BINARY','identity-provider',false,15,900,'INCOMPLETE','HIGH'),
 ('CONCURRENT_SESSIONS','SESSION','Concurrent sessions','Number of valid sessions for this application is within the Keycloak limit','CONCURRENT_SESSIONS_CLEAR','BINARY','keycloak',false,20,300,'INCOMPLETE','HIGH'),
 ('SESSION_AGE','SESSION','Session age','Active session age is within the configured Keycloak limit','SESSION_AGE_ACCEPTABLE','BINARY','keycloak',false,15,300,'INCOMPLETE','MEDIUM'),
 ('SESSION_ACTIVITY','SESSION','Session inactivity','Active session was used within the configured inactivity limit','SESSION_ACTIVITY_FRESH','BINARY','keycloak',false,15,300,'INCOMPLETE','HIGH'),
 ('ACTIVITY','BEHAVIOUR','Activity check','Activity anomaly detection result','ACTIVITY_CHECK','BINARY','telemetry-provider',false,50,900,'INCOMPLETE','MEDIUM'),
 ('BASELINE','BEHAVIOUR','Behavioural baseline','Result relative to an established baseline','BASELINE_CHECK','BINARY','telemetry-provider',false,50,86400,'INCOMPLETE','MEDIUM'),
 ('ACCOUNT_ACTIVE','IDENTITY','Account status','Authoritative enabled, unlocked account and membership check','ACCOUNT_ACTIVE','BINARY','identity-provider',true,50,300,'FAIL_SAFE','CRITICAL'),
 ('PROFILE','IDENTITY','Required profile verified','Server-validated required profile evidence','PROFILE_VERIFIED','BINARY','verification-provider',false,30,2592000,'INCOMPLETE','MEDIUM'),
 ('ACCOUNT_AGE','IDENTITY','Established account age','Account has existed for at least the configured Keycloak minimum age','ACCOUNT_AGE_ESTABLISHED','BINARY','keycloak',false,20,86400,'INCOMPLETE','LOW'),
 ('COMPROMISE_CLEAR','SECURITY','Compromise status','Authoritative result: SUCCESS only when no active confirmed compromise','COMPROMISE_CLEAR','BINARY','incident-provider',true,35,300,'FAIL_SAFE','CRITICAL'),
 ('INCIDENTS','SECURITY','Incident status','Active security incident check result','INCIDENTS_CLEAR','BINARY','incident-provider',false,30,900,'INCOMPLETE','HIGH'),
 ('ACCOUNT_TAKEOVER','SECURITY','Account takeover indicators','No active account-takeover indicator is associated with the account','ACCOUNT_TAKEOVER_CLEAR','BINARY','incident-provider',false,20,900,'INCOMPLETE','CRITICAL'),
 ('POLICY_VIOLATIONS','SECURITY','Policy violation history','No unresolved repeated high-severity policy violation is associated with the account','POLICY_VIOLATIONS_CLEAR','BINARY','incident-provider',false,15,900,'INCOMPLETE','HIGH')
on conflict(code) do nothing;

-- Upgrade the original two Network defaults only when they still have their shipped values.
-- Organisation configurations remain immutable and must be republished to opt into new parameters.
update trust_subcategory_master set name='IP reputation',description='Reputation of the connection source IP address',default_weight=30
where code='NETWORK_REPUTATION' and name='Network reputation' and default_weight=50;
update trust_subcategory_master set name='Unusual location',description='Location plausibility relative to the user’s recent activity',default_weight=20
where code='LOCATION' and name='Location check' and default_weight=50;

-- Preserve organisation choices. Adjust only unchanged platform defaults before creating new drafts.
update trust_subcategory_master set default_weight=35 where code='SESSION_VALID' and default_weight in (70,50);
update trust_subcategory_master set default_weight=15 where code='REAUTH' and default_weight in (30,20);
update trust_subcategory_master set default_weight=20 where code='CONCURRENT_SESSIONS' and default_weight=30;
update trust_subcategory_master set default_weight=50 where code='ACCOUNT_ACTIVE' and default_weight=70;
update trust_subcategory_master set default_weight=40 where code='DEVICE_KNOWN' and default_weight=50;
update trust_subcategory_master set default_weight=40 where code='DEVICE_POSTURE' and default_weight=50;
update trust_subcategory_master set default_weight=35 where code='COMPROMISE_CLEAR' and default_weight=70;

-- New trusted events are kept separate from unauthenticated legacy history.
create table if not exists trust_framework_signal (
  id uuid primary key, organization_id varchar(128) not null, application_id varchar(128) not null,
  subject_type varchar(64) not null, subject_id varchar(256) not null, session_id varchar(128),
  signal_type varchar(128) not null, outcome varchar(100) not null, source varchar(256) not null,
  observed_at timestamptz not null, received_at timestamptz not null default now(),
  unique(id,organization_id)
);
create index if not exists idx_framework_signal_scope on trust_framework_signal(organization_id,application_id,subject_type,subject_id,signal_type,observed_at desc);
