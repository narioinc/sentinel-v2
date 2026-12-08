use sentinel_proxy::config::model::{
    CacheConfig, EmbeddedCedarConfig, EnforcementMode, OnPdpError, PdpTransport, SentinelConfig,
    SentinelMode,
};
use sentinel_proxy::extractor::{CheckCanInput, PrincipalCheckInput, ResourceCheckInput};
use sentinel_proxy::pdp::embedded::EmbeddedCedarPdpClient;
use sentinel_proxy::pdp::PdpClient;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::path::PathBuf;

#[derive(Deserialize)]
struct OracleFile {
    cases: Vec<OracleCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OracleCase {
    name: String,
    namespace: String,
    policies: String,
    #[serde(default)]
    entities: Vec<Value>,
    principal: OraclePrincipal,
    action: String,
    resource: OracleResource,
    #[serde(default)]
    context: Option<Map<String, Value>>,
    expected_allowed: bool,
}

#[derive(Deserialize)]
struct OraclePrincipal {
    #[serde(rename = "type")]
    entity_type: String,
    id: String,
    #[serde(default)]
    roles: Vec<String>,
    #[serde(default)]
    attributes: Map<String, Value>,
}

#[derive(Deserialize)]
struct OracleResource {
    #[serde(rename = "type")]
    entity_type: String,
    id: String,
}

/// Differential Oracle (Rust side): evaluates the exact same `tests/differential/cedar_parity_cases.json`
/// evaluated by .NET `DifferentialCedarOracleTests.cs` to prove 100% .NET <-> Rust Cedar parity.
#[tokio::test]
async fn rust_embedded_cedar_matches_shared_differential_oracle() {
    let fixture_path = PathBuf::from("../../tests/differential/cedar_parity_cases.json");
    let raw = std::fs::read_to_string(&fixture_path)
        .expect("tests/differential/cedar_parity_cases.json must exist");
    let oracle: OracleFile = serde_json::from_str(&raw).expect("valid oracle JSON");
    assert!(oracle.cases.len() >= 15);

    for case in oracle.cases {
        let cfg = SentinelConfig {
            mode: SentinelMode::Embedded,
            transport: PdpTransport::Grpc,
            endpoint: "http://127.0.0.1:1".to_string(),
            app_id: Some("parity_app".to_string()),
            api_key: None,
            timeout_ms: 500,
            on_pdp_error: OnPdpError::Deny,
            enforcement_mode: EnforcementMode::Enforce,
            cache: CacheConfig::default(),
            embedded: EmbeddedCedarConfig {
                control_plane_url: None,
                policy_id: "default".to_string(),
                sync_interval_seconds: 60,
                static_policies: Some(case.policies),
                static_namespace: Some(case.namespace),
                static_entities_json: Some(serde_json::to_string(&case.entities).unwrap()),
            },
        };

        let pdp = EmbeddedCedarPdpClient::new(&cfg)
            .await
            .unwrap_or_else(|e| panic!("Case '{}' failed to init embedded Cedar: {e}", case.name));

        let input = CheckCanInput {
            app_id: "parity_app".to_string(),
            tenant_id: None,
            principal: PrincipalCheckInput {
                entity_type: case.principal.entity_type,
                id: case.principal.id,
                roles: case.principal.roles,
                attributes: case.principal.attributes,
            },
            action: case.action,
            resource: ResourceCheckInput {
                entity_type: case.resource.entity_type,
                id: case.resource.id,
                parents: Vec::new(),
                attributes: Map::new(),
            },
            context: case.context.unwrap_or_default(),
        };

        let dec = pdp
            .check_can(&input, None)
            .await
            .unwrap_or_else(|e| panic!("Case '{}' evaluation error: {e}", case.name));

        assert_eq!(
            dec.allowed, case.expected_allowed,
            "Differential parity mismatch on case '{}': Rust got {}, expected {}",
            case.name, dec.allowed, case.expected_allowed
        );
    }
}
