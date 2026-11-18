-- PostgreSQL / psql inspection queries. Run against trustdb after applying db/trust-framework.sql.
-- Replace these identifiers with a TEST organisation, application and canonical token subject.
\set org 'org_trust_test'
\set app 'app_trust_test'
\set subject 'canonical-keycloak-subject'

-- 1. Expected initial seed counts: seven categories, fourteen parameters.
select (select count(*) from trust_category_master) as categories,
       (select count(*) from trust_subcategory_master) as parameters;

-- 2. Configuration history: one ACTIVE version at most per organisation.
select id,organization_id,version,status,threshold_config,created_by,published_by,published_at
from org_trust_configuration where organization_id=:'org' order by version;
select organization_id,count(*) as active_versions from org_trust_configuration
where status='ACTIVE' group by organization_id having count(*)>1; -- Must return no rows.

-- 3. Enabled category totals must be 100 for every published configuration.
select c.organization_id,c.version,sum(p.weight_percentage) as category_total
from org_trust_configuration c join org_trust_category_config p on p.configuration_id=c.id
where c.organization_id=:'org' and c.status='ACTIVE' and p.enabled
group by c.organization_id,c.version;

-- 4. Enabled parameters within each enabled category must total 100.
select c.version,m.category_code,sum(p.weight_percentage) as parameter_total
from org_trust_configuration c
join org_trust_subcategory_config p on p.configuration_id=c.id and p.enabled
join trust_subcategory_master m on m.code=p.subcategory_code
join org_trust_category_config g on g.configuration_id=c.id and g.category_code=m.category_code and g.enabled
where c.organization_id=:'org' and c.status='ACTIVE' group by c.version,m.category_code order by m.category_code;

-- 5. Trusted evidence. Raw legacy trust_signal_event rows are deliberately not used by the new calculator.
select id,signal_type,outcome,source,session_id,observed_at,received_at
from trust_framework_signal where organization_id=:'org' and application_id=:'app' and subject_id=:'subject'
order by observed_at desc;

-- 6. Decisions and their exact configuration versions.
select id,configuration_id,configuration_version,session_id,score,outcome,complete,mandatory_failures,evaluated_at
from trust_evaluation where organization_id=:'org' and application_id=:'app' and subject_id=:'subject'
order by evaluated_at desc;

-- 7. Category contributions for the most recent evaluation.
select e.id,category->>'code' as category,category->>'score' as category_score,
       category->>'weight' as category_weight,category->>'contribution' as contribution
from trust_evaluation e cross join lateral jsonb_array_elements(e.result->'categories') category
where e.id=(select id from trust_evaluation where organization_id=:'org' and application_id=:'app'
            and subject_id=:'subject' order by evaluated_at desc limit 1);

-- 8. Individual reasons/evidence for that evaluation.
select s.category_code,s.subcategory_code,s.normalised_score,s.signal_status,s.reason_code,s.observed_at,s.evidence
from trust_evaluation_signal s where s.evaluation_id=(select id from trust_evaluation
where organization_id=:'org' and application_id=:'app' and subject_id=:'subject' order by evaluated_at desc limit 1)
order by s.category_code,s.subcategory_code;

-- 9. A failed mandatory control must never have an ALLOW result. Expected: no rows.
select id,score,outcome,mandatory_failures from trust_evaluation
where outcome='ALLOW' and (not complete or jsonb_array_length(mandatory_failures)>0);

-- 10. Audit changes and optional central delivery backlog.
select id,actor_id,action,entity_id,configuration_version,correlation_id,created_at,delivered_at,attempts
from trust_audit_event where organization_id=:'org' order by created_at desc limit 100;
select count(*) as pending_central_audit from trust_audit_event where delivered_at is null;

-- Run the following query separately on the ONBOARDING/IDENTITY database:
-- select event_id,created_at,delivered_at,attempts from trust_signal_outbox order by created_at desc limit 100;
