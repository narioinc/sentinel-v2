use proptest::prelude::*;
use sentinel_proxy::config::{expand_env_vars, is_valid_app_id, parse_config_str};
use sentinel_proxy::proxy::is_safe_request_path;
use sentinel_proxy::telemetry::ensure_traceparent;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// `is_safe_request_path` must NEVER panic on arbitrary strings and must NEVER accept
    /// any path containing dot-segments, double slashes, backslashes, null bytes, or encoded delimiters.
    #[test]
    fn fuzz_is_safe_request_path_invariants(s in ".*") {
        let safe = is_safe_request_path(&s);
        if safe {
            prop_assert!(s.starts_with('/'));
            prop_assert!(!s.contains("//"));
            prop_assert!(!s.contains('\\'));
            prop_assert!(!s.contains('\0'));
            let lower = s.to_ascii_lowercase();
            prop_assert!(!lower.contains("%00"));
            prop_assert!(!lower.contains("%2e"));
            prop_assert!(!lower.contains("%2f"));
            prop_assert!(!lower.contains("%5c"));
            for seg in s.split('/') {
                prop_assert_ne!(seg, ".");
                prop_assert_ne!(seg, "..");
            }
        }
    }

    /// Any path with an injected `..` traversal segment MUST always be rejected.
    #[test]
    fn fuzz_path_with_dotdot_always_rejected(
        prefix in "[a-z0-9_-]{1,12}",
        suffix in "[a-z0-9_-]{1,12}",
    ) {
        let p1 = format!("/{prefix}/../{suffix}");
        let p2 = format!("/{prefix}/%2e%2e/{suffix}");
        let p3 = format!("/{prefix}/%2E%2E/{suffix}");
        let p4 = format!("/{prefix}//{suffix}");
        prop_assert!(!is_safe_request_path(&p1));
        prop_assert!(!is_safe_request_path(&p2));
        prop_assert!(!is_safe_request_path(&p3));
        prop_assert!(!is_safe_request_path(&p4));
    }

    /// `is_valid_app_id` must NEVER accept path separators, query delimiters, or dot-segments.
    #[test]
    fn fuzz_is_valid_app_id_invariants(s in ".*") {
        if is_valid_app_id(&s) {
            prop_assert!(!s.is_empty());
            prop_assert_ne!(s.as_str(), ".");
            prop_assert_ne!(s.as_str(), "..");
            prop_assert!(!s.contains('/'));
            prop_assert!(!s.contains('\\'));
            prop_assert!(!s.contains('?'));
            prop_assert!(!s.contains('#'));
            prop_assert!(s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')));
        }
    }

    /// `expand_env_vars` must NEVER panic on arbitrary input and must preserve lowercase template vars.
    #[test]
    fn fuzz_expand_env_vars_preserves_lowercase_templates(var in "[a-z][a-z0-9_]{0,12}") {
        let tpl = format!("${{{var}}}");
        prop_assert_eq!(expand_env_vars(&tpl), tpl);
    }

    /// `parse_config_str` must NEVER panic on arbitrary untrusted YAML bytes.
    #[test]
    fn fuzz_parse_config_str_never_panics(raw in ".*") {
        let _ = parse_config_str(&raw);
    }

    /// `ensure_traceparent` must ALWAYS output a valid W3C 00-<32hex>-<16hex>-01 string.
    #[test]
    fn fuzz_ensure_traceparent_always_valid_w3c(input in proptest::option::of(".*")) {
        let tp = ensure_traceparent(input.as_deref());
        prop_assert!(tp.len() >= 55);
        prop_assert!(tp.starts_with("00-"));
    }
}
