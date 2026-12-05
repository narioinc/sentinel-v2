-- 1. Registered Tenant Applications (API owns active/latest versions on default policy)
CREATE TABLE IF NOT EXISTS apps (
    app_id              TEXT PRIMARY KEY,
    namespace           TEXT NOT NULL UNIQUE,
    display_name        TEXT NOT NULL,
    description         TEXT NULL,
    engine_type         TEXT NOT NULL DEFAULT 'cedar',
    default_policy_id   TEXT NOT NULL DEFAULT 'default',
    active_version      BIGINT NOT NULL DEFAULT 0,
    latest_version      BIGINT NOT NULL DEFAULT 0,
    created_at_utc      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at_utc      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 1b. Named Policy Profiles per App (1..N per App; "default" auto-created on app registration)
CREATE TABLE IF NOT EXISTS app_policies (
    app_id              TEXT NOT NULL REFERENCES apps(app_id) ON DELETE CASCADE,
    policy_id           TEXT NOT NULL,
    display_name        TEXT NOT NULL,
    description         TEXT NULL,
    active_version      BIGINT NOT NULL DEFAULT 0,
    latest_version      BIGINT NOT NULL DEFAULT 0,
    created_at_utc      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at_utc      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (app_id, policy_id)
);

-- 1c. Optional App Sub-Tenants (N:1 assignment to an AppPolicy; unregistered/suspended tenants are denied)
CREATE TABLE IF NOT EXISTS app_tenants (
    app_id              TEXT NOT NULL,
    tenant_id           TEXT NOT NULL,
    display_name        TEXT NOT NULL,
    assigned_policy_id  TEXT NOT NULL DEFAULT 'default',
    pinned_version      BIGINT NULL,
    status              TEXT NOT NULL DEFAULT 'Active', -- 'Active' | 'Suspended'
    created_at_utc      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at_utc      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (app_id, tenant_id),
    FOREIGN KEY (app_id, assigned_policy_id) REFERENCES app_policies(app_id, policy_id) ON DELETE RESTRICT
);

-- 2. Immutable Server-Versioned Policy Bundles (Never overwritten or deleted on rollback)
CREATE TABLE IF NOT EXISTS policy_bundle_versions (
    app_id                  TEXT NOT NULL,
    policy_id               TEXT NOT NULL DEFAULT 'default',
    version                 BIGINT NOT NULL,
    schema_source           TEXT NOT NULL,
    schema_json             JSONB NOT NULL,
    policies_source         TEXT NOT NULL,
    change_notes            TEXT NULL,
    checksum_sha256         TEXT NOT NULL,
    registered_entity_types JSONB NOT NULL DEFAULT '[]'::jsonb,
    registered_actions      JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_by              TEXT NOT NULL,
    created_at_utc          TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (app_id, policy_id, version),
    FOREIGN KEY (app_id, policy_id) REFERENCES app_policies(app_id, policy_id) ON DELETE CASCADE
);

-- 3. Immutable Version Activation & Rollback Audit Trail
CREATE TABLE IF NOT EXISTS policy_activation_history (
    activation_id       BIGSERIAL PRIMARY KEY,
    app_id              TEXT NOT NULL REFERENCES apps(app_id) ON DELETE CASCADE,
    policy_id           TEXT NOT NULL DEFAULT 'default',
    from_version        BIGINT NOT NULL,
    to_version          BIGINT NOT NULL,
    action_type         TEXT NOT NULL, -- 'Publish' | 'Rollback' | 'RollForward'
    reason              TEXT NOT NULL,
    acted_by            TEXT NOT NULL,
    acted_at_utc        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_policy_activation_app_time
    ON policy_activation_history (app_id, policy_id, acted_at_utc DESC);

-- 4. Unified PIP Entity Store (tenant_id = '_app' for app-wide entities visible to all tenants)
CREATE TABLE IF NOT EXISTS authz_entities (
    app_id              TEXT NOT NULL,
    tenant_id           TEXT NOT NULL DEFAULT '_app',
    entity_type         TEXT NOT NULL,
    entity_id           TEXT NOT NULL,
    parent_refs         JSONB NOT NULL DEFAULT '[]'::jsonb,
    attributes          JSONB NOT NULL DEFAULT '{}'::jsonb,
    revision            BIGINT NOT NULL DEFAULT 1,
    updated_at_utc      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (app_id, tenant_id, entity_type, entity_id)
) PARTITION BY HASH (app_id);

CREATE TABLE IF NOT EXISTS authz_entities_p0 PARTITION OF authz_entities FOR VALUES WITH (MODULUS 4, REMAINDER 0);
CREATE TABLE IF NOT EXISTS authz_entities_p1 PARTITION OF authz_entities FOR VALUES WITH (MODULUS 4, REMAINDER 1);
CREATE TABLE IF NOT EXISTS authz_entities_p2 PARTITION OF authz_entities FOR VALUES WITH (MODULUS 4, REMAINDER 2);
CREATE TABLE IF NOT EXISTS authz_entities_p3 PARTITION OF authz_entities FOR VALUES WITH (MODULUS 4, REMAINDER 3);

CREATE INDEX IF NOT EXISTS idx_authz_entities_parents ON authz_entities USING GIN (parent_refs);

-- 5. Permanent & Short-Lived Temporary (JIT) Role Grants (tenant_id = '_app' for app-wide roles)
CREATE TABLE IF NOT EXISTS principal_role_grants (
    grant_id            TEXT PRIMARY KEY,
    app_id              TEXT NOT NULL REFERENCES apps(app_id) ON DELETE CASCADE,
    tenant_id           TEXT NOT NULL DEFAULT '_app',
    principal_type      TEXT NOT NULL,
    principal_id        TEXT NOT NULL,
    role_id             TEXT NOT NULL,
    grant_type          TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'Active',
    valid_from_utc      TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at_utc      TIMESTAMPTZ NULL,
    reason              TEXT NULL,
    granted_by          TEXT NOT NULL,
    updated_at_utc      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_temp_role_expiry CHECK (
        (grant_type = 'Permanent' AND expires_at_utc IS NULL) OR
        (grant_type = 'Temporary' AND expires_at_utc IS NOT NULL AND expires_at_utc > valid_from_utc)
    )
);

CREATE INDEX IF NOT EXISTS idx_role_grants_lookup
    ON principal_role_grants (app_id, tenant_id, principal_type, principal_id)
    WHERE status = 'Active';

CREATE INDEX IF NOT EXISTS idx_role_grants_active_expiry
    ON principal_role_grants (expires_at_utc)
    WHERE status = 'Active' AND expires_at_utc IS NOT NULL;

-- 6. Registered Cross-App (M2M) Client Mapping
CREATE TABLE IF NOT EXISTS app_m2m_clients (
    target_app_id       TEXT NOT NULL REFERENCES apps(app_id) ON DELETE CASCADE,
    oauth_client_id     TEXT NOT NULL,
    principal_type      TEXT NOT NULL DEFAULT 'ExternalApp',
    principal_id        TEXT NOT NULL,
    enabled             BOOLEAN NOT NULL DEFAULT true,
    created_at_utc      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (target_app_id, oauth_client_id)
);

-- 7. Decision Audit Log (tracks optional tenant_id & resolved policy_id)
CREATE TABLE IF NOT EXISTS audit_decisions (
    audit_id                BIGSERIAL PRIMARY KEY,
    timestamp_utc           TIMESTAMPTZ NOT NULL DEFAULT now(),
    app_id                  TEXT NOT NULL,
    tenant_id               TEXT NULL,
    policy_id               TEXT NOT NULL DEFAULT 'default',
    policy_version          BIGINT NOT NULL,
    principal_uid           TEXT NOT NULL,
    action_name             TEXT NOT NULL,
    resource_uid            TEXT NOT NULL,
    allowed                 BOOLEAN NOT NULL,
    determining_policies    JSONB NOT NULL DEFAULT '[]'::jsonb,
    duration_ms             DOUBLE PRECISION NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_decisions_app_time
    ON audit_decisions (app_id, timestamp_utc DESC);

-- 8. Built-In Encrypted/Hashed Secret Store (backs default ISecretStorageProvider for App API Keys)
CREATE TABLE IF NOT EXISTS app_secret_envelopes (
    key_path        TEXT PRIMARY KEY,
    secret_hash     TEXT NOT NULL,
    metadata_json   JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at_utc  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at_utc  TIMESTAMPTZ NOT NULL,
    revoked         BOOLEAN NOT NULL DEFAULT false,
    revoked_at_utc  TIMESTAMPTZ NULL,
    last_used_at_utc TIMESTAMPTZ NULL
);

CREATE INDEX IF NOT EXISTS idx_app_secret_envelopes_prefix
    ON app_secret_envelopes (key_path text_pattern_ops);
