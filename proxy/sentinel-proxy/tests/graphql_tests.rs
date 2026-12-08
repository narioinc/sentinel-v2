use std::collections::HashMap;
use std::sync::Arc;

use sentinel_proxy::config::parse_config_str;
use sentinel_proxy::extractor::{AuthzPlan, ExtractionEngine, IncomingRequestContext};
use sentinel_proxy::extractor::jwt::JwtVerifierRegistry;
use sentinel_proxy::graphql::{parse_graphql_json, GraphqlParseError};
use serde_json::json;

#[test]
fn graphql_parser_resolves_aliases_fragments_and_detects_introspection() {
    // 1. Alias bypass attempt: `innocent: deleteUser` MUST resolve to real field `deleteUser`
    let body = json!({
        "query": "mutation Sneaky($id: ID!) { innocent: deleteUser(id: $id) { ok } }",
        "operationName": "Sneaky",
        "variables": { "id": "user-99" }
    });
    let parsed = parse_graphql_json(&body, 15).unwrap();
    assert_eq!(parsed.operation_type, "mutation");
    assert_eq!(parsed.operation_name.as_deref(), Some("Sneaky"));
    assert_eq!(parsed.root_fields, vec!["deleteUser"]);
    assert!(!parsed.has_introspection);

    // 2. Named fragment + inline fragment expansion at root
    let frag_body = json!({
        "query": r#"
            query Multi {
                invoice(id: "1") { amount }
                ... on Query { auditLogs { id } }
                ...SecretFrag
            }
            fragment SecretFrag on Query {
                adminSecrets { key }
            }
        "#
    });
    let frag_parsed = parse_graphql_json(&frag_body, 15).unwrap();
    assert_eq!(
        frag_parsed.root_fields,
        vec!["invoice", "auditLogs", "adminSecrets"]
    );
    assert!(!frag_parsed.has_introspection);

    // 3. Introspection detection (__schema / __type) even when nested or aliased
    let intro_body = json!({
        "query": "query { sneakySchema: __schema { types { name } } }"
    });
    let intro_parsed = parse_graphql_json(&intro_body, 15).unwrap();
    assert!(intro_parsed.has_introspection);

    // 4. Depth limit enforcement
    let deep_body = json!({
        "query": "query { a { b { c { d { e } } } } }"
    });
    let err = parse_graphql_json(&deep_body, 3).unwrap_err();
    assert!(matches!(err, GraphqlParseError::DepthExceeded { observed: 5, limit: 3 }));
}

#[tokio::test]
async fn graphql_route_builds_single_batch_and_blocks_introspection() {
    let yaml = r#"
version: "1"
sentinel:
  mode: embedded
  endpoint: "http://127.0.0.1:9999"
  app_id: "app_billing"
defaults:
  principal:
    type: { literal: "User" }
    id: { header: "X-User-Id" }
routes:
  - name: graphql-gateway
    methods: ["POST"]
    path: "/graphql"
    graphql:
      action_template: "${operation_type}:${root_field}"
      resource_type: { literal: "GraphQLOperation" }
      resource_id_variable: "id"
      block_introspection: true
      max_depth: 10
"#;
    let cfg = parse_config_str(yaml).expect("valid graphql proxy config");
    let jwt_reg = Arc::new(JwtVerifierRegistry::new(&cfg.jwt_verifiers).unwrap());
    let extractor = ExtractionEngine::from_config(&cfg, jwt_reg);
    let route = &cfg.routes[0];

    let mut headers = HashMap::new();
    headers.insert("x-user-id".to_string(), "alice".to_string());

    // 1. Single mutation with variable extraction -> AuthzPlan::Single
    let single_body = serde_json::to_vec(&json!({
        "query": "mutation Approve($id: ID!) { approveInvoice(id: $id) { status } }",
        "operationName": "Approve",
        "variables": { "id": "inv-42" }
    }))
    .unwrap();
    let mut req1 = IncomingRequestContext::new(
        "POST".into(),
        "/graphql".into(),
        None,
        None,
        "127.0.0.1".into(),
        HashMap::new(),
        headers.clone(),
        Some(single_body),
    );
    let plan1 = extractor.build_plan(&cfg, route, &mut req1).await.unwrap();
    match plan1 {
        AuthzPlan::Single(inp) => {
            assert_eq!(inp.action, "mutation:approveInvoice");
            assert_eq!(inp.resource.entity_type, "GraphQLOperation");
            assert_eq!(inp.resource.id, "inv-42");
            assert_eq!(
                inp.context.get("graphql_operation_type").and_then(|v| v.as_str()),
                Some("mutation")
            );
        }
        other => panic!("expected Single plan, got {other:?}"),
    }

    // 2. Multi-root-field query -> AuthzPlan::Batch (all root fields checked atomically)
    let multi_body = serde_json::to_vec(&json!({
        "query": "query { invoice { id } hidden: deleteAll { ok } }"
    }))
    .unwrap();
    let mut req2 = IncomingRequestContext::new(
        "POST".into(),
        "/graphql".into(),
        None,
        None,
        "127.0.0.1".into(),
        HashMap::new(),
        headers.clone(),
        Some(multi_body),
    );
    let plan2 = extractor.build_plan(&cfg, route, &mut req2).await.unwrap();
    match plan2 {
        AuthzPlan::Batch(batch) => {
            let actions: Vec<&str> = batch.items.iter().map(|i| i.action.as_str()).collect();
            assert_eq!(actions, vec!["query:invoice", "query:deleteAll"]);
        }
        other => panic!("expected Batch plan, got {other:?}"),
    }

    // 3. Introspection blocked -> AuthzPlan::Deny
    let intro_body = serde_json::to_vec(&json!({
        "query": "query { __schema { queryType { name } } }"
    }))
    .unwrap();
    let mut req3 = IncomingRequestContext::new(
        "POST".into(),
        "/graphql".into(),
        None,
        None,
        "127.0.0.1".into(),
        HashMap::new(),
        headers,
        Some(intro_body),
    );
    let plan3 = extractor.build_plan(&cfg, route, &mut req3).await.unwrap();
    assert!(matches!(plan3, AuthzPlan::Deny { .. }));
}
