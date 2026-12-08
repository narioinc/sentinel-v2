use std::collections::{HashMap, HashSet};

use graphql_parser::query::{
    Definition, Document, FragmentDefinition, OperationDefinition, Selection, SelectionSet,
};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedGraphqlRequest {
    pub operation_type: String,
    pub operation_name: Option<String>,
    pub root_fields: Vec<String>,
    pub has_introspection: bool,
    pub max_depth_observed: usize,
    pub variables: serde_json::Map<String, Value>,
}

#[derive(Debug, thiserror::Error)]
pub enum GraphqlParseError {
    #[error("GraphQL request body must be a JSON object with a non-empty 'query' string")]
    MissingQuery,
    #[error("Invalid GraphQL syntax: {0}")]
    SyntaxError(String),
    #[error("GraphQL document contains no executable operations")]
    NoOperation,
    #[error("GraphQL document contains multiple operations; 'operationName' is required")]
    AmbiguousOperation,
    #[error("Requested GraphQL operation '{0}' was not found in document")]
    OperationNotFound(String),
    #[error("GraphQL query depth ({observed}) exceeds configured maximum ({limit})")]
    DepthExceeded { observed: usize, limit: usize },
    #[error("GraphQL operation selected no root fields")]
    NoRootFields,
}

/// Parses a standard GraphQL-over-HTTP JSON payload (`{ query, operationName?, variables? }`),
/// resolves aliases & fragments to true root schema field names, detects `__schema`/`__type`
/// introspection anywhere in the selection tree, and checks query depth.
pub fn parse_graphql_json(
    body_json: &Value,
    max_depth: usize,
) -> Result<ParsedGraphqlRequest, GraphqlParseError> {
    let obj = body_json
        .as_object()
        .ok_or(GraphqlParseError::MissingQuery)?;
    let query_str = obj
        .get("query")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(GraphqlParseError::MissingQuery)?;

    let requested_op_name = obj
        .get("operationName")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let variables = obj
        .get("variables")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();

    let doc: Document<'_, &str> = graphql_parser::parse_query(query_str)
        .map_err(|e| GraphqlParseError::SyntaxError(e.to_string()))?;

    let mut fragments: HashMap<&str, &FragmentDefinition<'_, &str>> = HashMap::new();
    let mut operations: Vec<&OperationDefinition<'_, &str>> = Vec::new();

    for def in &doc.definitions {
        match def {
            Definition::Fragment(frag) => {
                fragments.insert(frag.name, frag);
            }
            Definition::Operation(op) => operations.push(op),
        }
    }

    if operations.is_empty() {
        return Err(GraphqlParseError::NoOperation);
    }

    let selected_op = if let Some(ref target_name) = requested_op_name {
        operations
            .into_iter()
            .find(|op| operation_name(op).as_deref() == Some(target_name.as_str()))
            .ok_or_else(|| GraphqlParseError::OperationNotFound(target_name.clone()))?
    } else if operations.len() == 1 {
        operations[0]
    } else {
        return Err(GraphqlParseError::AmbiguousOperation);
    };

    let (op_type, op_name, sel_set) = match selected_op {
        OperationDefinition::SelectionSet(ss) => ("query".to_string(), None, ss),
        OperationDefinition::Query(q) => (
            "query".to_string(),
            q.name.map(str::to_string),
            &q.selection_set,
        ),
        OperationDefinition::Mutation(m) => (
            "mutation".to_string(),
            m.name.map(str::to_string),
            &m.selection_set,
        ),
        OperationDefinition::Subscription(s) => (
            "subscription".to_string(),
            s.name.map(str::to_string),
            &s.selection_set,
        ),
    };

    let mut root_fields = Vec::new();
    let mut seen_root = HashSet::new();
    let mut active_frags = HashSet::new();
    collect_root_fields(sel_set, &fragments, &mut active_frags, &mut seen_root, &mut root_fields);

    if root_fields.is_empty() {
        return Err(GraphqlParseError::NoRootFields);
    }

    let mut has_introspection = false;
    let mut depth_frags = HashSet::new();
    let max_depth_observed = inspect_tree(
        sel_set,
        &fragments,
        &mut depth_frags,
        0,
        &mut has_introspection,
    );

    if max_depth > 0 && max_depth_observed > max_depth {
        return Err(GraphqlParseError::DepthExceeded {
            observed: max_depth_observed,
            limit: max_depth,
        });
    }

    Ok(ParsedGraphqlRequest {
        operation_type: op_type,
        operation_name: op_name.or(requested_op_name),
        root_fields,
        has_introspection,
        max_depth_observed,
        variables,
    })
}

fn operation_name<'a>(op: &OperationDefinition<'a, &'a str>) -> Option<String> {
    match op {
        OperationDefinition::SelectionSet(_) => None,
        OperationDefinition::Query(q) => q.name.map(str::to_string),
        OperationDefinition::Mutation(m) => m.name.map(str::to_string),
        OperationDefinition::Subscription(s) => s.name.map(str::to_string),
    }
}

fn collect_root_fields<'a>(
    set: &SelectionSet<'a, &'a str>,
    fragments: &HashMap<&'a str, &FragmentDefinition<'a, &'a str>>,
    visited_frags: &mut HashSet<&'a str>,
    seen_fields: &mut HashSet<String>,
    out: &mut Vec<String>,
) {
    for item in &set.items {
        match item {
            Selection::Field(field) => {
                // Always use `field.name` (NOT `field.alias`) so aliases cannot bypass policies!
                let name = field.name.to_string();
                if seen_fields.insert(name.clone()) {
                    out.push(name);
                }
            }
            Selection::InlineFragment(inline) => {
                collect_root_fields(
                    &inline.selection_set,
                    fragments,
                    visited_frags,
                    seen_fields,
                    out,
                );
            }
            Selection::FragmentSpread(spread) => {
                if visited_frags.insert(spread.fragment_name) {
                    if let Some(frag) = fragments.get(spread.fragment_name) {
                        collect_root_fields(
                            &frag.selection_set,
                            fragments,
                            visited_frags,
                            seen_fields,
                            out,
                        );
                    }
                    visited_frags.remove(spread.fragment_name);
                }
            }
        }
    }
}

fn inspect_tree<'a>(
    set: &SelectionSet<'a, &'a str>,
    fragments: &HashMap<&'a str, &FragmentDefinition<'a, &'a str>>,
    visited_frags: &mut HashSet<&'a str>,
    current_depth: usize,
    has_introspection: &mut bool,
) -> usize {
    let mut deepest = current_depth;
    for item in &set.items {
        match item {
            Selection::Field(field) => {
                if field.name == "__schema" || field.name == "__type" {
                    *has_introspection = true;
                }
                let field_depth = current_depth + 1;
                if field_depth > deepest {
                    deepest = field_depth;
                }
                if !field.selection_set.items.is_empty() {
                    let child = inspect_tree(
                        &field.selection_set,
                        fragments,
                        visited_frags,
                        field_depth,
                        has_introspection,
                    );
                    if child > deepest {
                        deepest = child;
                    }
                }
            }
            Selection::InlineFragment(inline) => {
                let child = inspect_tree(
                    &inline.selection_set,
                    fragments,
                    visited_frags,
                    current_depth,
                    has_introspection,
                );
                if child > deepest {
                    deepest = child;
                }
            }
            Selection::FragmentSpread(spread) => {
                if visited_frags.insert(spread.fragment_name) {
                    if let Some(frag) = fragments.get(spread.fragment_name) {
                        let child = inspect_tree(
                            &frag.selection_set,
                            fragments,
                            visited_frags,
                            current_depth,
                            has_introspection,
                        );
                        if child > deepest {
                            deepest = child;
                        }
                    }
                    visited_frags.remove(spread.fragment_name);
                }
            }
        }
    }
    deepest
}
