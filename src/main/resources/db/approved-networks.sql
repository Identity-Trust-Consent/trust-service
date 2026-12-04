-- Apply to trustdb. Use CIDR ranges controlled by the organisation or its VPN.
CREATE TABLE IF NOT EXISTS trust_approved_network (
    id UUID PRIMARY KEY,
    organization_id VARCHAR(128) NOT NULL,
    label VARCHAR(150) NOT NULL,
    network CIDR NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (organization_id, network)
);
