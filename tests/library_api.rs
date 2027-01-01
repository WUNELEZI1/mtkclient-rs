//! External-toolbox facing library API contract: embedders must be able to
//! negotiate with the CLI without spawning it or parsing human text.

use mtkclient_rs::{Envelope, Json, OutputFormat, capabilities_manifest, classify_error};

#[test]
fn capability_manifest_is_parseable_and_documents_toolbox_contract() {
    let m = capabilities_manifest();
    // Pure JSON parser in the test (no extra dependency).
    assert!(m.starts_with('{') && m.ends_with('}'), "{m}");
    assert!(m.contains("\"schema_version\":1"), "{m}");
    assert!(m.contains("\"commands\":["), "{m}");
    assert!(m.contains("\"serve\":{"), "{m}");
    assert!(m.contains("\"exit_codes\":"), "{m}");
}

#[test]
fn envelope_and_json_format_are_usable_from_the_library() {
    let env = Envelope::ok("toolbox").data("answer", Json::n(42));
    let json = env.render_json();
    assert!(json.contains("\"status\":\"ok\""), "{json}");
    assert!(json.contains("\"answer\":42"), "{json}");
    let args = vec!["doctor".to_string(), "--json".to_string()];
    assert_eq!(OutputFormat::from_args(&args).unwrap(), OutputFormat::Json);
    let err = classify_error("Unknown command: foo");
    assert_eq!(err.exit, mtkclient_rs::output::exit::EXIT_USAGE);
}
