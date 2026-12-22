//! End-to-end CLI tests. These spawn the built binary and exercise the full
//! pipeline against deterministic fixtures; no network access is required.

use std::io::Write;

use assert_cmd::Command;
use observatory_testutil::spec::{
    spec_enum_with_doc, spec_function, spec_function_with_doc, spec_struct, spec_struct_with_doc,
    spec_union_with_doc, ty_udt,
};
use observatory_testutil::{minimal_module, module_with_spec};
use predicates::prelude::*;
use serde_json::Value;
use stellar_xdr::{ScSpecEntry, ScSpecTypeDef};

fn binary() -> Command {
    Command::cargo_bin("stellar-contract-platform").expect("binary builds")
}

fn write_temp(bytes: &[u8], suffix: &str) -> tempfile::NamedTempFile {
    let mut file = tempfile::Builder::new()
        .suffix(suffix)
        .tempfile()
        .expect("create temp file");
    file.write_all(bytes).expect("write temp file");
    file.flush().expect("flush temp file");
    file
}

fn contract_entries() -> Vec<ScSpecEntry> {
    vec![
        spec_function(
            "transfer",
            &[("to", ty_udt("Recipient")), ("amount", ScSpecTypeDef::I128)],
            Some(ScSpecTypeDef::Bool),
        ),
        spec_struct("Recipient", &[("address", ScSpecTypeDef::Address)]),
    ]
}

#[test]
fn inspect_reports_contract_spec() {
    let file = write_temp(&module_with_spec(&contract_entries()), ".wasm");
    binary()
        .args(["inspect", file.path().to_str().unwrap(), "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"has_contract_spec\": true"))
        .stdout(predicate::str::contains("\"schema_version\""));
}

#[test]
fn stdin_inspect_and_fingerprint_match_file_input() {
    let module = module_with_spec(&contract_entries());
    let file = write_temp(&module, ".wasm");
    let path = file.path().to_str().unwrap();

    for command in ["inspect", "fingerprint"] {
        let from_path = binary()
            .args([command, path, "--json"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let from_stdin = binary()
            .args([command, "-", "--json"])
            .write_stdin(module.clone())
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        assert_eq!(from_path, from_stdin, "stdin must match file for {command}");
    }
}

#[test]
fn oversized_stdin_is_rejected_at_the_limit() {
    use std::process::{Command, Stdio};
    let mut child = Command::new(assert_cmd::cargo::cargo_bin!("stellar-contract-platform"))
        .args(["inspect", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn binary");
    {
        let mut stdin = child.stdin.take().expect("piped stdin");
        let chunk = vec![0u8; 1024 * 1024];
        let mut written = 0;
        while written <= observatory_core::limits::MAX_WASM_BYTES {
            if stdin.write_all(&chunk).is_err() {
                break;
            }
            written += chunk.len();
        }
    }
    let output = child.wait_with_output().expect("wait for binary");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("stdin"), "{stderr}");
    assert!(stderr.contains("byte limit"), "{stderr}");
}

#[test]
fn diff_rejects_stdin_on_both_sides() {
    binary()
        .args(["diff", "-", "-"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("stdin"));
}

#[test]
fn json_reports_include_producer_metadata_without_changing_data() {
    let output = binary()
        .args(["doctor", "--json"])
        .output()
        .expect("run doctor");
    assert!(output.status.success());
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["schema_version"], "1.0");
    assert_eq!(document["kind"], "doctor");
    assert_eq!(document["tool"], "stellar-contract-platform");
    assert_eq!(document["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(document["data"]["tool"], "stellar-contract-platform");

    let error = binary()
        .args(["inspect", "definitely-missing.wasm", "--json"])
        .output()
        .expect("run missing inspect");
    assert_eq!(error.status.code(), Some(3));
    let document: serde_json::Value = serde_json::from_slice(&error.stdout).unwrap();
    assert_eq!(document["schema_version"], "1.0");
    assert_eq!(document["kind"], "error");
    assert_eq!(document["tool"], "stellar-contract-platform");
    assert_eq!(document["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(document["code"], "io");
}

#[test]
fn inspect_dumps_a_custom_section_and_reports_absence() {
    let module = observatory_testutil::module_with_custom_section("hello", &[9, 8, 7]);
    let file = write_temp(&module, ".wasm");
    binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--dump-section",
            "hello",
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"present\": true"))
        .stdout(predicate::str::contains("\"hex\": \"090807\""));

    binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--dump-section",
            "missing",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("custom section `missing`: absent"));
}

#[test]
fn inspect_security_emits_audit() {
    let file = write_temp(&module_with_spec(&contract_entries()), ".wasm");
    binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--security",
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"audit\""));
}

#[test]
fn inspect_security_applies_a_baseline_suppression() {
    let wasm = module_with_spec(&contract_entries());
    let file = write_temp(&wasm, ".wasm");
    let baseline = write_temp(
        b"suppressions:\n  - rule: artifact.no-code\n    reason: generated artifact\n",
        ".yml",
    );
    binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--security",
            "--baseline",
            baseline.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"suppressed\": 1"))
        .stdout(predicate::str::contains("\"findings\": []"));
}

#[test]
fn inspect_security_rejects_an_invalid_baseline() {
    let wasm = module_with_spec(&contract_entries());
    let file = write_temp(&wasm, ".wasm");
    let baseline = write_temp(
        b"{\"suppressions\":[{\"rule\":\"artifact.nope\",\"reason\":\"x\"}]}",
        ".json",
    );
    binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--security",
            "--baseline",
            baseline.path().to_str().unwrap(),
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("unknown audit rule id"));
}

fn multi_finding_entries() -> Vec<ScSpecEntry> {
    vec![
        spec_function("", &[("x", ty_udt("Missing"))], None),
        spec_function("dup", &[], None),
        spec_function("dup", &[], None),
    ]
}

fn inspect_security_json(extra_args: &[&str]) -> serde_json::Value {
    let file = write_temp(&module_with_spec(&multi_finding_entries()), ".wasm");
    let path = file.path().to_str().unwrap().to_string();
    let mut args = vec!["inspect", path.as_str(), "--security", "--json"];
    args.extend_from_slice(extra_args);
    let output = binary().args(&args).assert().success().get_output().clone();
    serde_json::from_slice(&output.stdout).expect("valid inspect JSON")
}

#[test]
fn inspect_security_rule_filter_includes_only_listed_rules() {
    let document = inspect_security_json(&[
        "--rule",
        "artifact.no-code",
        "--rule",
        "function.unknown-type",
    ]);
    let findings = document["data"]["audit"]["findings"]
        .as_array()
        .expect("findings");
    let ids: Vec<&str> = findings
        .iter()
        .map(|finding| finding["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["artifact.no-code", "function.unknown-type"]);
    assert_eq!(
        document["data"]["audit"]["rule_filter"],
        serde_json::json!({
            "include": ["artifact.no-code", "function.unknown-type"],
            "ignore": [],
            "effective": ["artifact.no-code", "function.unknown-type"],
        })
    );
}

#[test]
fn inspect_security_rule_filter_ignores_listed_rules() {
    let document = inspect_security_json(&["--ignore-rule", "artifact.no-code"]);
    let findings = document["data"]["audit"]["findings"]
        .as_array()
        .expect("findings");
    assert!(!findings.is_empty());
    assert!(findings
        .iter()
        .all(|finding| finding["id"] != "artifact.no-code"));
    assert!(findings
        .iter()
        .any(|finding| finding["id"] == "function.empty-name"));
    assert_eq!(
        document["data"]["audit"]["rule_filter"]["ignore"],
        serde_json::json!(["artifact.no-code"])
    );
}

#[test]
fn inspect_security_rule_filter_combines_include_and_ignore() {
    let document = inspect_security_json(&[
        "--rule",
        "artifact.no-code",
        "--rule",
        "function.unknown-type",
        "--ignore-rule",
        "function.empty-name",
    ]);
    let findings = document["data"]["audit"]["findings"]
        .as_array()
        .expect("findings");
    let ids: Vec<&str> = findings
        .iter()
        .map(|finding| finding["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["artifact.no-code", "function.unknown-type"]);
    assert_eq!(
        document["data"]["audit"]["rule_filter"],
        serde_json::json!({
            "include": ["artifact.no-code", "function.unknown-type"],
            "ignore": ["function.empty-name"],
            "effective": ["artifact.no-code", "function.unknown-type"],
        })
    );
}

#[test]
fn inspect_security_rule_filter_takes_precedence_over_config_enabled() {
    let config = write_temp(
        b"audit:\n  enabled:\n    - spec.error\n  severity:\n    artifact.no-code: ERROR\n",
        ".yml",
    );
    let document = inspect_security_json(&[
        "--config",
        config.path().to_str().unwrap(),
        "--rule",
        "artifact.no-code",
    ]);
    let findings = document["data"]["audit"]["findings"]
        .as_array()
        .expect("findings");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["id"], "artifact.no-code");
    assert_eq!(findings[0]["severity"], "ERROR");
    assert_eq!(
        document["data"]["audit"]["rule_filter"]["effective"],
        serde_json::json!(["artifact.no-code"])
    );
}

#[test]
fn inspect_security_rule_filter_rejects_conflicts() {
    let file = write_temp(&module_with_spec(&contract_entries()), ".wasm");
    binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--security",
            "--rule",
            "artifact.no-code",
            "--ignore-rule",
            "artifact.no-code",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("artifact.no-code"))
        .stderr(predicate::str::contains("both included"));
}

#[test]
fn inspect_security_rule_filter_rejects_unknown_ids_with_guidance() {
    let file = write_temp(&module_with_spec(&contract_entries()), ".wasm");
    for flag in ["--rule", "--ignore-rule"] {
        binary()
            .args([
                "inspect",
                file.path().to_str().unwrap(),
                "--security",
                flag,
                "artifact.nope",
            ])
            .assert()
            .code(2)
            .stderr(predicate::str::contains(
                "unknown audit rule id `artifact.nope`",
            ))
            .stderr(predicate::str::contains("artifact.no-code"))
            .stderr(predicate::str::contains("audit rules"));
    }
}

#[test]
fn inspect_security_rule_filter_rejects_an_empty_effective_set() {
    let file = write_temp(&module_with_spec(&contract_entries()), ".wasm");
    let config = write_temp(b"audit:\n  enabled:\n    - artifact.no-code\n", ".yml");
    binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--security",
            "--config",
            config.path().to_str().unwrap(),
            "--ignore-rule",
            "artifact.no-code",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("select no rules"));
}

#[test]
fn inspect_security_rule_filter_requires_security_flag() {
    let file = write_temp(&module_with_spec(&contract_entries()), ".wasm");
    binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--rule",
            "artifact.no-code",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("--security"));
}

#[test]
fn inspect_security_rule_filter_is_omitted_without_flags() {
    let file = write_temp(&module_with_spec(&contract_entries()), ".wasm");
    let output = binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--security",
            "--json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(document["data"]["audit"].get("rule_filter").is_none());
}

#[test]
fn inspect_security_rule_filter_applies_to_sarif_and_metadata() {
    let file = write_temp(&module_with_spec(&multi_finding_entries()), ".wasm");
    let output = binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--security",
            "--rule",
            "artifact.no-code",
            "--rule",
            "function.unknown-type",
            "--ignore-rule",
            "function.empty-name",
            "--format",
            "sarif",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let rules = document["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .expect("rules");
    let results = document["runs"][0]["results"].as_array().expect("results");
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0]["id"], "artifact.no-code");
    assert_eq!(rules[1]["id"], "function.unknown-type");
    assert!(!results.is_empty());
    assert!(results.iter().all(|result| matches!(
        result["ruleId"].as_str(),
        Some("artifact.no-code" | "function.unknown-type")
    )));
    assert_eq!(
        document["runs"][0]["properties"]["rule_filter"],
        serde_json::json!({
            "include": ["artifact.no-code", "function.unknown-type"],
            "ignore": ["function.empty-name"],
            "effective": ["artifact.no-code", "function.unknown-type"],
        })
    );
}

#[test]
fn inspect_security_rule_filter_can_select_experimental_rules() {
    let file = write_temp(&minimal_module(), ".wasm");
    let output = binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--security",
            "--rule",
            "artifact.no-contract-spec",
            "--json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let findings = document["data"]["audit"]["findings"]
        .as_array()
        .expect("findings");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["id"], "artifact.no-contract-spec");
    assert_eq!(findings[0]["experimental"], true);
    assert_eq!(
        document["data"]["audit"]["rule_filter"]["effective"],
        serde_json::json!(["artifact.no-contract-spec"])
    );
}

#[test]
fn inspect_security_baseline_comparison_reports_only_new_findings() {
    let mut entries = contract_entries();
    entries.push(spec_function("", &[], None));
    let file = write_temp(&module_with_spec(&entries), ".wasm");

    let baseline_output = binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--security",
            "--json",
        ])
        .output()
        .expect("run inspect");
    assert!(baseline_output.status.success());
    let baseline: Value = serde_json::from_slice(&baseline_output.stdout).unwrap();
    let baseline_findings = baseline["data"]["audit"]["findings"].as_array().unwrap();
    assert_eq!(baseline_findings.len(), 2);
    let baseline_file = write_temp(baseline_output.stdout.as_slice(), ".json");

    let identical = binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--security",
            "--baseline",
            baseline_file.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run identical baseline");
    assert!(identical.status.success());
    let identical: Value = serde_json::from_slice(&identical.stdout).unwrap();
    assert_eq!(
        identical["data"]["audit"]["findings"],
        serde_json::json!([])
    );
    assert_eq!(
        identical["data"]["audit"]["baselined_findings"],
        serde_json::json!(baseline_findings.clone())
    );
    assert_eq!(identical["data"]["audit"]["status"], "PASS");
    assert!(identical["data"]["audit"].get("removed_findings").is_none());

    let mut modified = baseline.clone();
    modified["data"]["audit"]["findings"]
        .as_array_mut()
        .unwrap()
        .retain(|finding| finding["id"] != "artifact.no-code");
    let modified_text = serde_json::to_vec(&modified).unwrap();
    let modified_file = write_temp(&modified_text, ".json");
    let added = binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--security",
            "--baseline",
            modified_file.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run modified baseline");
    assert!(added.status.success());
    let added: Value = serde_json::from_slice(&added.stdout).unwrap();
    let new_findings = added["data"]["audit"]["findings"].as_array().unwrap();
    assert_eq!(new_findings.len(), 1);
    assert_eq!(new_findings[0]["id"], "artifact.no-code");
    let baselined = added["data"]["audit"]["baselined_findings"]
        .as_array()
        .unwrap();
    assert_eq!(baselined.len(), 1);
    assert_eq!(baselined[0]["id"], "function.empty-name");

    let mut with_stale = baseline.clone();
    with_stale["data"]["audit"]["findings"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "id": "spec.error",
            "severity": "ERROR",
            "message": "stale",
            "path": "function::gone",
            "experimental": false
        }));
    let stale_text = serde_json::to_vec(&with_stale).unwrap();
    let stale_file = write_temp(&stale_text, ".json");
    let stale = binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--security",
            "--baseline",
            stale_file.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run stale baseline");
    assert!(stale.status.success());
    let stale: Value = serde_json::from_slice(&stale.stdout).unwrap();
    let removed = stale["data"]["audit"]["removed_findings"]
        .as_array()
        .unwrap();
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0]["rule"], "spec.error");
    assert_eq!(removed[0]["path"], "function::gone");
}

#[test]
fn inspect_security_rejects_a_wrong_kind_baseline_report() {
    let wasm = module_with_spec(&contract_entries());
    let file = write_temp(&wasm, ".wasm");
    let baseline = write_temp(
        br#"{"schema_version":"1.0","kind":"events","data":{"events":[]}}"#,
        ".json",
    );
    binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--security",
            "--baseline",
            baseline.path().to_str().unwrap(),
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("not an audit report"));
}

#[test]
fn inspect_security_reports_suppression_diagnostics_without_reasons() {
    let wasm = module_with_spec(&contract_entries());
    let file = write_temp(&wasm, ".wasm");
    let today = observatory_audit::current_utc_date();
    let secret_reason = "SENSITIVE_REASON_DO_NOT_PRINT";
    let baseline_text = format!(
        "suppressions:
  - rule: artifact.no-code
    reason: generated artifact
    expires: {today}
  - rule: spec.error
    path: function::missing
    reason: {secret_reason}
"
    );
    let baseline = write_temp(baseline_text.as_bytes(), ".yml");

    let output = binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--security",
            "--baseline",
            baseline.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run inspect");
    assert!(output.status.success());
    let raw = String::from_utf8(output.stdout).unwrap();
    assert!(!raw.contains(secret_reason));
    let body: Value = serde_json::from_str(&raw).unwrap();
    let summary = &body["data"]["suppression_summary"];
    assert_eq!(summary["total_entries"], 2);
    assert_eq!(summary["matched_entries"], 1);
    assert_eq!(summary["expiry_warning_days"], 30);
    assert_eq!(
        summary["unmatched_entries"],
        serde_json::json!([{ "rule": "spec.error", "path": "function::missing" }])
    );
    let expiring = summary["expiring_soon"].as_array().unwrap();
    assert_eq!(expiring.len(), 1);
    assert_eq!(expiring[0]["rule"], "artifact.no-code");
    assert_eq!(expiring[0]["expires"], today);
    assert_eq!(expiring[0]["days_remaining"], 0);

    let human = binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--security",
            "--baseline",
            baseline.path().to_str().unwrap(),
        ])
        .output()
        .expect("run inspect human");
    assert!(human.status.success());
    let stdout = String::from_utf8(human.stdout).unwrap();
    assert!(stdout.contains("suppression unmatched: spec.error function::missing"));
    assert!(stdout.contains(&format!(
        "suppression expiring: artifact.no-code <none> expires {today}"
    )));
    assert!(!stdout.contains(secret_reason));
}

#[test]
fn inspect_security_clean_suppression_emits_no_diagnostics() {
    let wasm = module_with_spec(&contract_entries());
    let file = write_temp(&wasm, ".wasm");
    let baseline = write_temp(
        b"suppressions:\n  - rule: artifact.no-code\n    reason: generated artifact\n",
        ".yml",
    );
    let output = binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--security",
            "--baseline",
            baseline.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run inspect");
    assert!(output.status.success());
    let body: Value = serde_json::from_slice(&output.stdout).unwrap();
    let summary = &body["data"]["suppression_summary"];
    assert_eq!(summary["unmatched_entries"], serde_json::json!([]));
    assert_eq!(summary["expiring_soon"], serde_json::json!([]));

    let human = binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--security",
            "--baseline",
            baseline.path().to_str().unwrap(),
        ])
        .output()
        .expect("run inspect human");
    assert!(human.status.success());
    let stdout = String::from_utf8(human.stdout).unwrap();
    assert!(!stdout.contains("suppression unmatched"));
    assert!(!stdout.contains("suppression expiring"));
}

#[test]
fn spec_lists_functions() {
    let file = write_temp(&module_with_spec(&contract_entries()), ".wasm");
    binary()
        .args(["spec", file.path().to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("transfer"));
}

fn documented_entries() -> Vec<ScSpecEntry> {
    vec![
        spec_function_with_doc(
            "transfer",
            "Transfer tokens to a recipient.\nEmits a transfer event.",
            &[("to", ty_udt("Recipient")), ("amount", ScSpecTypeDef::I128)],
            Some(ScSpecTypeDef::Bool),
        ),
        spec_struct_with_doc(
            "Recipient",
            "A transfer recipient.",
            &[
                ("address", "The recipient address.", ScSpecTypeDef::Address),
                ("memo", "", ScSpecTypeDef::U32),
            ],
        ),
        spec_union_with_doc(
            "Payload",
            "A transfer payload.",
            &[
                ("None", "No payload.", None),
                (
                    "Amount",
                    "An amount payload.",
                    Some(vec![ScSpecTypeDef::I128]),
                ),
            ],
        ),
        spec_enum_with_doc(
            "Status",
            "Transfer status.",
            &[("Active", "The transfer is active.", 0), ("Paused", "", 1)],
        ),
    ]
}

#[test]
fn spec_renders_documentation_in_human_output() {
    let file = write_temp(&module_with_spec(&documented_entries()), ".wasm");
    let path = file.path().to_str().unwrap();
    binary()
        .args(["spec", path])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Transfer tokens to a recipient.\n      Emits a transfer event.",
        ))
        .stdout(predicate::str::contains("A transfer recipient."))
        .stdout(predicate::str::contains("A transfer payload."))
        .stdout(predicate::str::contains("Transfer status."));

    // JSON output is unchanged: docs remain structured fields on the model.
    binary()
        .args(["spec", path, "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "\"doc\": \"Transfer tokens to a recipient.\\\\nEmits a transfer event.\"",
        ));
}

#[test]
fn spec_omits_empty_documentation() {
    let file = write_temp(&module_with_spec(&contract_entries()), ".wasm");
    let output = binary()
        .args(["spec", file.path().to_str().unwrap()])
        .output()
        .expect("run binary");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("fn transfer"));
    assert!(
        !stdout.lines().any(|line| line.trim().is_empty()),
        "empty docs must not emit blank lines: {stdout}"
    );
}

#[test]
fn spec_type_renders_udt_documentation() {
    let file = write_temp(&module_with_spec(&documented_entries()), ".wasm");
    let path = file.path().to_str().unwrap();

    binary()
        .args(["spec", path, "--type", "Recipient"])
        .assert()
        .success()
        .stdout(predicate::str::contains("struct Recipient"))
        .stdout(predicate::str::contains("A transfer recipient."))
        .stdout(predicate::str::contains("field address: address"))
        .stdout(predicate::str::contains("The recipient address."));

    binary()
        .args(["spec", path, "--type", "Payload"])
        .assert()
        .success()
        .stdout(predicate::str::contains("union Payload"))
        .stdout(predicate::str::contains("A transfer payload."))
        .stdout(predicate::str::contains("case None"))
        .stdout(predicate::str::contains("No payload."))
        .stdout(predicate::str::contains("case Amount(i128)"))
        .stdout(predicate::str::contains("An amount payload."));

    let first = binary()
        .args(["spec", path, "--type", "Status"])
        .output()
        .expect("run binary");
    assert!(first.status.success());
    let stdout = String::from_utf8_lossy(&first.stdout);
    assert!(stdout.contains("enum Status"));
    assert!(stdout.contains("Transfer status."));
    assert!(stdout.contains("case Active = 0"));
    assert!(stdout.contains("The transfer is active."));

    // The same type renders identically on repeated runs.
    let second = binary()
        .args(["spec", path, "--type", "Status"])
        .output()
        .expect("run binary");
    assert_eq!(first.stdout, second.stdout);

    // JSON output remains structured and unchanged.
    binary()
        .args(["spec", path, "--type", "Recipient", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "\"doc\": \"The recipient address.\"",
        ));
}

#[test]
fn fingerprint_is_sha256() {
    let module = minimal_module();
    let file = write_temp(&module, ".wasm");
    let output = binary()
        .args(["fingerprint", file.path().to_str().unwrap(), "--json"])
        .output()
        .expect("run fingerprint");
    assert!(output.status.success());
    let document: Value = serde_json::from_slice(&output.stdout).expect("fingerprint JSON");
    let data = &document["data"];
    assert_eq!(data["algorithm"], "sha256");
    assert_eq!(data["version"], 1);
    assert_eq!(
        data["artifact_sha256"],
        observatory_wasm::artifact_fingerprint(&module)
    );
    assert_eq!(data["artifact_sha256"].as_str().unwrap().len(), 64);
    assert!(data["interface_sha256"].is_null());

    let human = binary()
        .args(["fingerprint", file.path().to_str().unwrap()])
        .output()
        .expect("run fingerprint human");
    assert!(human.status.success());
    let stdout = String::from_utf8(human.stdout).expect("utf-8 output");
    assert!(stdout.contains("algorithm: sha256"));
    assert!(stdout.contains("version: 1"));
}

#[test]
fn fingerprint_explain_reports_same_default_and_stable_components() {
    let module = module_with_spec(&contract_entries());
    let file = write_temp(&module, ".wasm");
    let path = file.path().to_str().unwrap();

    let default_json: Value = serde_json::from_slice(
        &binary()
            .args(["fingerprint", path, "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    )
    .unwrap();
    assert!(default_json["data"].get("components").is_none());

    let first = binary()
        .args(["fingerprint", path, "--explain", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let second = binary()
        .args(["fingerprint", path, "--explain", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert_eq!(first, second, "explain output must be reproducible");

    let explained: Value = serde_json::from_slice(&first).unwrap();
    assert_eq!(
        explained["data"]["artifact_sha256"],
        default_json["data"]["artifact_sha256"]
    );
    assert_eq!(
        explained["data"]["interface_sha256"],
        default_json["data"]["interface_sha256"]
    );

    let components = explained["data"]["components"]
        .as_array()
        .expect("components array");
    let names: Vec<_> = components
        .iter()
        .map(|component| component["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec!["artifact", "contract_spec", "canonical_interface"]
    );

    let spec_section =
        observatory_wasm::extract_custom_section(&module, observatory_wasm::CONTRACT_SPEC_SECTION)
            .unwrap()
            .expect("spec section");
    let interface = observatory_interface::ContractInterface::from_wasm(&module).unwrap();
    let canonical = interface.canonical_json().unwrap();

    assert_eq!(components[0]["size_bytes"], module.len() as u64);
    assert_eq!(
        components[0]["sha256"],
        default_json["data"]["artifact_sha256"]
    );
    assert_eq!(components[1]["size_bytes"], spec_section.len() as u64);
    assert_eq!(
        components[1]["sha256"],
        observatory_wasm::artifact_fingerprint(&spec_section)
    );
    assert_eq!(components[2]["size_bytes"], canonical.len() as u64);
    assert_eq!(components[2]["sha256"], interface.fingerprint().unwrap());
    assert_eq!(
        components[2]["sha256"],
        default_json["data"]["interface_sha256"]
    );

    let default_text = String::from_utf8(
        binary()
            .args(["fingerprint", path])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone(),
    )
    .unwrap();
    let explain_text = String::from_utf8(
        binary()
            .args(["fingerprint", path, "--explain"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone(),
    )
    .unwrap();
    for line in default_text.lines() {
        assert!(explain_text.contains(line), "explain text missing `{line}`");
    }
    assert!(explain_text.contains("components:"));
    for name in ["artifact", "contract_spec", "canonical_interface"] {
        assert!(explain_text.contains(name), "explain text missing `{name}`");
    }
}

#[test]
fn fingerprint_explain_separates_code_only_and_spec_only_changes() {
    let base = module_with_spec(&contract_entries());
    let mut code_changed = base.clone();
    code_changed.extend(observatory_testutil::custom_section(
        "code",
        &[0xde, 0xad, 0xbe, 0xef],
    ));
    let spec_changed = module_with_spec(&[
        spec_function(
            "transfer",
            &[("to", ty_udt("Recipient")), ("amount", ScSpecTypeDef::U64)],
            Some(ScSpecTypeDef::Bool),
        ),
        spec_struct("Recipient", &[("address", ScSpecTypeDef::Address)]),
    ]);

    let base_file = write_temp(&base, ".wasm");
    let code_file = write_temp(&code_changed, ".wasm");
    let spec_file = write_temp(&spec_changed, ".wasm");

    let explain = |path: &std::path::Path| -> Value {
        let output = binary()
            .args(["fingerprint", path.to_str().unwrap(), "--explain", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        serde_json::from_slice(&output).unwrap()
    };
    let component = |document: &Value, name: &str| -> Value {
        document["data"]["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|component| component["name"].as_str() == Some(name))
            .expect("component present")["sha256"]
            .clone()
    };

    let base_doc = explain(base_file.path());
    let code_doc = explain(code_file.path());
    let spec_doc = explain(spec_file.path());

    assert_ne!(
        component(&base_doc, "artifact"),
        component(&code_doc, "artifact")
    );
    assert_eq!(
        component(&base_doc, "contract_spec"),
        component(&code_doc, "contract_spec")
    );
    assert_eq!(
        component(&base_doc, "canonical_interface"),
        component(&code_doc, "canonical_interface")
    );

    assert_ne!(
        component(&base_doc, "contract_spec"),
        component(&spec_doc, "contract_spec")
    );
    assert_ne!(
        component(&base_doc, "canonical_interface"),
        component(&spec_doc, "canonical_interface")
    );
}

#[test]
fn diff_accepts_exported_interface_json_against_wasm() {
    let old_wasm =
        module_with_spec(&[spec_function("a", &[], None), spec_function("b", &[], None)]);
    let new_wasm = module_with_spec(&[spec_function("a", &[], None)]);
    let exported = observatory_interface::ContractInterface::from_wasm(&old_wasm).unwrap();
    let interface_json = write_temp(&exported.canonical_json().unwrap(), ".json");
    let new = write_temp(&new_wasm, ".wasm");

    let first = binary()
        .args([
            "diff",
            interface_json.path().to_str().unwrap(),
            new.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("function::b"))
        .stdout(predicate::str::contains("breaking"))
        .get_output()
        .stdout
        .clone();
    let second = binary()
        .args([
            "diff",
            interface_json.path().to_str().unwrap(),
            new.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert_eq!(first, second, "JSON vs WASM diff must be deterministic");

    let invalid = write_temp(b"{not json", ".json");
    binary()
        .args([
            "diff",
            invalid.path().to_str().unwrap(),
            new.path().to_str().unwrap(),
        ])
        .assert()
        .code(4)
        .stderr(predicate::str::contains("invalid interface JSON"));
}

#[test]
fn diff_and_compat_report_breaking_change() {
    let old = write_temp(
        &module_with_spec(&[spec_function("a", &[], None), spec_function("b", &[], None)]),
        ".wasm",
    );
    let new = write_temp(&module_with_spec(&[spec_function("a", &[], None)]), ".wasm");

    binary()
        .args([
            "diff",
            old.path().to_str().unwrap(),
            new.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("function::b"))
        .stdout(predicate::str::contains("breaking"));

    binary()
        .args([
            "compat",
            old.path().to_str().unwrap(),
            new.path().to_str().unwrap(),
        ])
        .assert()
        .code(6)
        .stdout(predicate::str::contains("incompatible"));
}

#[cfg(not(feature = "live"))]
#[test]
fn rpc_commands_without_fixture_report_missing_live_feature() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let wasm_file = write_temp(&wasm, ".wasm");
    let wasm_path = wasm_file.path().to_str().unwrap();
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let url = "https://rpc.example.org";
    let cases: Vec<Vec<&str>> = vec![
        vec!["deployment", "inspect", &contract_id, "--rpc-url", url],
        vec![
            "verify",
            "artifact",
            wasm_path,
            "--contract",
            &contract_id,
            "--rpc-url",
            url,
        ],
        vec![
            "verify",
            "interface",
            wasm_path,
            "--contract",
            &contract_id,
            "--rpc-url",
            url,
        ],
        vec!["events", "--rpc-url", url],
    ];
    for args in cases {
        binary()
            .args(&args)
            .assert()
            .code(2)
            .stderr(predicate::str::contains(
                "live RPC transport is not enabled in this build",
            ))
            .stderr(predicate::str::contains("--features live"))
            .stderr(predicate::str::contains("--rpc-fixture"));
    }
}

#[cfg(not(feature = "live"))]
#[test]
fn events_without_input_still_fails_without_live_feature() {
    binary()
        .args(["events"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("--features live"));
}

#[cfg(feature = "live")]
fn serve_rpc_fixture(fixture: &str) -> String {
    use observatory_rpc::{MockTransport, Transport};
    use std::io::{Read, Write as _};

    let value: Value = serde_json::from_str(fixture).expect("fixture JSON");
    let transport = MockTransport::from_json(&value).expect("mock transport");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind local server");
    let addr = listener.local_addr().expect("local address");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let mut buffer = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut header_end = None;
            while header_end.is_none() {
                let read = stream.read(&mut chunk).unwrap_or(0);
                if read == 0 {
                    break;
                }
                buffer.extend_from_slice(&chunk[..read]);
                header_end = buffer.windows(4).position(|window| window == b"\r\n\r\n");
            }
            let Some(header_end) = header_end else {
                continue;
            };
            let headers = String::from_utf8_lossy(&buffer[..header_end]).to_ascii_lowercase();
            let content_length = headers
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let body_start = header_end + 4;
            while buffer.len() < body_start + content_length {
                let read = stream.read(&mut chunk).unwrap_or(0);
                if read == 0 {
                    break;
                }
                buffer.extend_from_slice(&chunk[..read]);
            }
            let body_end = (body_start + content_length).min(buffer.len());
            let Ok(request) = serde_json::from_slice::<Value>(&buffer[body_start..body_end]) else {
                continue;
            };
            let Ok(response) = transport.send(&request) else {
                continue;
            };
            let bytes = serde_json::to_vec(&response).expect("response JSON");
            let headers = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                bytes.len()
            );
            let _ = stream.write_all(headers.as_bytes());
            let _ = stream.write_all(&bytes);
            let _ = stream.flush();
        }
    });
    format!("http://{addr}")
}

#[cfg(feature = "live")]
#[test]
fn deployment_inspect_uses_live_rpc_url_without_fixture() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let url = serve_rpc_fixture(&deployment_fixture([7u8; 32], &wasm));
    binary()
        .args([
            "deployment",
            "inspect",
            &contract_id,
            "--rpc-url",
            &url,
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"found\": true"));
}

#[cfg(feature = "live")]
#[test]
fn verify_artifact_uses_live_rpc_url_without_fixture() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let wasm_file = write_temp(&wasm, ".wasm");
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let url = serve_rpc_fixture(&instance_fixture([7u8; 32]));
    binary()
        .args([
            "verify",
            "artifact",
            wasm_file.path().to_str().unwrap(),
            "--contract",
            &contract_id,
            "--rpc-url",
            &url,
            "--json",
        ])
        .assert()
        .code(7)
        .stdout(predicate::str::contains("\"status\": \"MISMATCH\""));
}

#[cfg(feature = "live")]
#[test]
fn verify_interface_uses_live_rpc_url_without_fixture() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let wasm_file = write_temp(&wasm, ".wasm");
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let url = serve_rpc_fixture(&deployment_fixture([7u8; 32], &wasm));
    binary()
        .args([
            "verify",
            "interface",
            wasm_file.path().to_str().unwrap(),
            "--contract",
            &contract_id,
            "--rpc-url",
            &url,
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"interface_match\": true"));
}

#[cfg(feature = "live")]
#[test]
fn events_rpc_uses_live_url_and_configured_endpoint() {
    use stellar_xdr::{Limits, ScVal, WriteXdr};
    let value = ScVal::Bool(true).to_xdr_base64(Limits::none()).unwrap();
    let fixture = format!(
        r#"{{"getEvents":{{"events":[{{"contractId":"CAAA","type":"contract","topics":["{value}"],"data":"{value}"}}]}}}}"#
    );
    let url = serve_rpc_fixture(&fixture);
    binary()
        .args(["events", "--rpc-url", &url, "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"returned\": 1"));

    let config = write_temp(
        format!("rpc:\n  endpoint: {url}\nproject:\n  network: testnet\n").as_bytes(),
        ".yml",
    );
    binary()
        .args([
            "events",
            "--config",
            config.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"returned\": 1"));
}

#[cfg(feature = "live")]
#[test]
fn live_rpc_rejects_ssrf_blocked_endpoint_before_connecting() {
    binary()
        .args(["events", "--rpc-url", "https://169.254.169.254"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("169.254.169.254"))
        .stderr(predicate::str::contains("blocked by the SSRF policy"));
}

#[test]
fn events_filters_fixture() {
    use stellar_xdr::{Limits, ScSymbol, StringM, WriteXdr};
    let topic = stellar_xdr::ScVal::Symbol(ScSymbol(StringM::try_from("transfer").unwrap()))
        .to_xdr_base64(Limits::none())
        .unwrap();
    let fixture = format!(
        r#"{{"events":[{{"contractId":"CAAA","type":"contract","topics":["{topic}"],"data":null}}]}}"#
    );
    let file = write_temp(fixture.as_bytes(), ".json");
    binary()
        .args([
            "events",
            file.path().to_str().unwrap(),
            "--topic",
            "transfer",
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"returned\": 1"));
}

#[test]
fn events_accepts_structured_topic_filters() {
    use stellar_xdr::{Limits, ScSymbol, StringM, WriteXdr};
    let symbol = |text: &str| {
        stellar_xdr::ScVal::Symbol(ScSymbol(StringM::try_from(text).unwrap()))
            .to_xdr_base64(Limits::none())
            .unwrap()
    };
    let fixture = format!(
        r#"{{"events":[{{"contractId":"CAAA","type":"contract","topics":["{}","{}"],"data":null}},{{"contractId":"CBBB","type":"contract","topics":["{}"],"data":null}}]}}"#,
        symbol("transfer"),
        symbol("from"),
        symbol("mint")
    );
    let file = write_temp(fixture.as_bytes(), ".json");
    let path = file.path().to_str().unwrap();

    binary()
        .args(["events", path, "--topic", "name=transfer", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"returned\": 1"))
        .stdout(predicate::str::contains("CAAA"));

    binary()
        .args(["events", path, "--topic", "index1=from", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"returned\": 1"))
        .stdout(predicate::str::contains("CAAA"));

    binary()
        .args(["events", path, "--topic", "index0=mint", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("CBBB"));

    binary()
        .args(["events", path, "--topic", "index1=transfer", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"returned\": 0"));

    binary()
        .args(["events", path, "--topic", "foo=bar"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("malformed topic filter"));
}

#[test]
fn events_filters_by_inclusive_ledger_range() {
    use stellar_xdr::{Limits, ScSymbol, StringM, WriteXdr};
    let topic = stellar_xdr::ScVal::Symbol(ScSymbol(StringM::try_from("transfer").unwrap()))
        .to_xdr_base64(Limits::none())
        .unwrap();
    let fixture = format!(
        r#"{{"events":[
            {{"ledger":10,"type":"contract","topics":["{topic}"],"data":null}},
            {{"ledger":11,"type":"contract","topics":["{topic}"],"data":null}},
            {{"ledger":12,"type":"contract","topics":["{topic}"],"data":null}}
        ]}}"#
    );
    let file = write_temp(fixture.as_bytes(), ".json");
    let path = file.path().to_str().unwrap();

    let output = binary()
        .args([
            "events",
            path,
            "--from-ledger",
            "11",
            "--to-ledger",
            "12",
            "--json",
        ])
        .output()
        .expect("run events");
    assert!(output.status.success());
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let ledgers: Vec<u64> = document["data"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["ledger"].as_u64().unwrap())
        .collect();
    assert_eq!(ledgers, vec![11, 12]);
    assert_eq!(document["data"]["returned"], 2);

    let point = binary()
        .args([
            "events",
            path,
            "--from-ledger",
            "10",
            "--to-ledger",
            "10",
            "--json",
        ])
        .output()
        .expect("run events");
    assert!(point.status.success());
    let document: serde_json::Value = serde_json::from_slice(&point.stdout).unwrap();
    assert_eq!(document["data"]["events"].as_array().unwrap().len(), 1);
    assert_eq!(document["data"]["events"][0]["ledger"], 10);

    binary()
        .args([
            "events",
            path,
            "--from-ledger",
            "12",
            "--to-ledger",
            "11",
            "--json",
        ])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("\"code\":\"invalid_input\""));
}

#[test]
fn completions_emit_non_empty_scripts() {
    for shell in ["bash", "zsh", "fish", "powershell"] {
        binary()
            .args(["completions", shell])
            .assert()
            .success()
            .stdout(predicate::str::is_empty().not())
            .stdout(predicate::str::contains("stellar-contract-platform"));
    }
}

#[test]
fn doctor_reports_capabilities() {
    let transport = if cfg!(feature = "live") {
        "live HTTP transport"
    } else {
        "fixture/mock only"
    };
    binary()
        .args(["doctor", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("fingerprint"))
        .stdout(predicate::str::contains(transport));
}

#[test]
fn missing_file_is_an_input_error() {
    binary()
        .args(["inspect", "definitely-missing.wasm"])
        .assert()
        .code(3);
}

#[test]
fn invalid_arguments_are_a_usage_error() {
    binary().arg("not-a-command").assert().code(2);
}

#[test]
fn api_openapi_documents_contract_routes() {
    binary()
        .args(["api", "openapi"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"openapi\""))
        .stdout(predicate::str::contains("/api/v1/contracts/inspect"))
        .stdout(predicate::str::contains("securitySchemes"));
}

#[test]
fn format_json_matches_the_json_flag() {
    binary()
        .args(["doctor", "--format", "json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"schema_version\""));
    binary()
        .args(["doctor", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"schema_version\""));
}

#[test]
fn json_compact_emits_single_line_identical_to_pretty() {
    let pretty = binary()
        .args(["doctor", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let compact = binary()
        .args(["doctor", "--json", "--compact"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let pretty_text = String::from_utf8(pretty).expect("utf-8 pretty JSON");
    let compact_text = String::from_utf8(compact).expect("utf-8 compact JSON");
    let pretty_value: serde_json::Value =
        serde_json::from_str(&pretty_text).expect("valid pretty JSON");
    let compact_value: serde_json::Value =
        serde_json::from_str(&compact_text).expect("valid compact JSON");
    assert_eq!(pretty_value, compact_value);
    assert!(compact_text.ends_with('\n'));
    assert_eq!(compact_text.matches('\n').count(), 1);
}

#[test]
fn compact_requires_json_output() {
    binary()
        .args(["doctor", "--compact"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("--compact requires JSON output"));
    binary()
        .args(["doctor", "--format", "text", "--compact"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("--compact requires JSON output"));
    let file = write_temp(&minimal_module(), ".wasm");
    binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--security",
            "--format",
            "sarif",
            "--compact",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("--compact requires JSON output"));
}

#[test]
fn inspect_security_emits_deterministic_sarif() {
    let file = write_temp(&minimal_module(), ".wasm");
    let path = file.path().to_str().unwrap().to_string();
    let run = || {
        let output = binary()
            .args(["inspect", &path, "--security", "--format", "sarif"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        String::from_utf8(output).expect("utf-8 stdout")
    };

    let first = run();
    assert_eq!(first, run(), "SARIF output must be deterministic");
    let document: serde_json::Value = serde_json::from_str(&first).expect("valid SARIF JSON");
    assert_eq!(document["version"], "2.1.0");
    let rules = document["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .expect("rules");
    let results = document["runs"][0]["results"].as_array().expect("results");
    assert!(rules.iter().any(|rule| rule["id"] == "artifact.no-code"));
    assert!(!results.is_empty());
    for result in results {
        let rule_id = result["ruleId"].as_str().expect("result rule id");
        assert!(rules.iter().any(|rule| rule["id"] == rule_id));
    }
}

#[test]
fn sarif_requires_the_security_flag() {
    let file = write_temp(&minimal_module(), ".wasm");
    binary()
        .args([
            "inspect",
            file.path().to_str().unwrap(),
            "--format",
            "sarif",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("inspect --security"));
}

#[test]
fn format_human_is_an_alias_for_text() {
    binary()
        .args(["doctor", "--format", "human"])
        .assert()
        .success()
        .stdout(predicate::str::contains("stellar-contract-platform"))
        .stdout(predicate::str::contains("\"schema_version\"").not());
    binary()
        .args(["doctor", "--format", "text"])
        .assert()
        .success()
        .stdout(predicate::str::contains("stellar-contract-platform"));
}

#[test]
fn verbose_writes_diagnostics_to_stderr_and_quiet_suppresses_them() {
    binary()
        .args(["doctor", "--verbose"])
        .assert()
        .success()
        .stderr(predicate::str::contains("running `doctor`"));
    binary()
        .args(["doctor"])
        .assert()
        .success()
        .stderr(predicate::str::is_empty());
    binary()
        .args(["doctor", "--verbose", "--quiet"])
        .assert()
        .success()
        .stderr(predicate::str::is_empty())
        .stdout(predicate::str::contains("stellar-contract-platform"));
}

fn instance_xdr(hash: [u8; 32]) -> String {
    use stellar_xdr::{
        ContractDataDurability, ContractDataEntry, ContractExecutable, ContractId, ExtensionPoint,
        Hash, LedgerEntryData, Limits, ScAddress, ScContractInstance, ScVal, WriteXdr,
    };
    let data = LedgerEntryData::ContractData(ContractDataEntry {
        ext: ExtensionPoint::V0,
        contract: ScAddress::Contract(ContractId(Hash([9u8; 32]))),
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
        val: ScVal::ContractInstance(ScContractInstance {
            executable: ContractExecutable::Wasm(Hash(hash)),
            storage: None,
        }),
    });
    data.to_xdr_base64(Limits::none()).unwrap()
}

fn code_xdr(wasm: &[u8], hash: [u8; 32]) -> String {
    use stellar_xdr::{
        ContractCodeCostInputs, ContractCodeEntry, ContractCodeEntryExt, ContractCodeEntryV1,
        ExtensionPoint, Hash, LedgerEntryData, Limits, WriteXdr,
    };
    let data = LedgerEntryData::ContractCode(ContractCodeEntry {
        ext: ContractCodeEntryExt::V1(ContractCodeEntryV1 {
            ext: ExtensionPoint::V0,
            cost_inputs: ContractCodeCostInputs {
                ext: ExtensionPoint::V0,
                n_instructions: 1,
                n_functions: 1,
                n_globals: 0,
                n_table_entries: 0,
                n_types: 0,
                n_data_segments: 0,
                n_elem_segments: 0,
                n_imports: 0,
                n_exports: 1,
                n_data_segment_bytes: 0,
            },
        }),
        hash: Hash(hash),
        code: wasm.to_vec().try_into().unwrap(),
    });
    data.to_xdr_base64(Limits::none()).unwrap()
}

fn instance_fixture(hash: [u8; 32]) -> String {
    format!(
        r#"{{"getLedgerEntries":{{"__sequence":[{{"entries":[{{"key":"","xdr":"{}"}}]}}]}}}}"#,
        instance_xdr(hash)
    )
}

fn deployment_fixture(hash: [u8; 32], wasm: &[u8]) -> String {
    format!(
        r#"{{"getLedgerEntries":{{"__sequence":[{{"entries":[{{"key":"","xdr":"{}"}}]}},{{"entries":[{{"key":"","xdr":"{}"}}]}}]}}}}"#,
        instance_xdr(hash),
        code_xdr(wasm, hash)
    )
}

const EMPTY_LEDGER_ENTRIES_FIXTURE: &str =
    r#"{"getLedgerEntries":{"__sequence":[{"entries":[]}]}}"#;

fn verify_artifact_args<'a>(wasm: &'a str, contract: &'a str, fixture: &'a str) -> [&'a str; 7] {
    [
        "verify",
        "artifact",
        wasm,
        "--contract",
        contract,
        "--rpc-fixture",
        fixture,
    ]
}

#[test]
fn unsupported_configuration_extension_exits_5() {
    let config = write_temp(b"project: {}\n", ".txt");
    let config = config.path().to_str().unwrap();
    binary()
        .args(["inspect", "unused.wasm", "--config", config, "--json"])
        .assert()
        .code(5)
        .stdout(predicate::str::contains("\"kind\":\"error\""))
        .stdout(predicate::str::contains("\"code\":\"unsupported\""));

    binary()
        .args(["inspect", "unused.wasm", "--config", config])
        .assert()
        .code(5)
        .stderr(predicate::str::contains("error: unsupported:"))
        .stderr(predicate::str::contains(
            "unsupported configuration extension",
        ));
}

#[test]
fn verify_artifact_mismatch_exits_7() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let wasm_file = write_temp(&wasm, ".wasm");
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let fixture = instance_fixture([7u8; 32]);
    let fixture_file = write_temp(fixture.as_bytes(), ".json");
    let args = verify_artifact_args(
        wasm_file.path().to_str().unwrap(),
        &contract_id,
        fixture_file.path().to_str().unwrap(),
    );

    binary()
        .args(args)
        .arg("--json")
        .assert()
        .code(7)
        .stdout(predicate::str::contains("\"kind\": \"verify\""))
        .stdout(predicate::str::contains("\"status\": \"MISMATCH\""))
        .stdout(predicate::str::contains("\"deployed_wasm_hash\""));

    binary()
        .args(args)
        .assert()
        .code(7)
        .stdout(predicate::str::contains("status: Mismatch"))
        .stdout(predicate::str::contains("deployed_wasm_hash:"));
}

#[test]
fn verify_artifact_inconclusive_exits_8() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let wasm_file = write_temp(&wasm, ".wasm");
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let fixture_file = write_temp(EMPTY_LEDGER_ENTRIES_FIXTURE.as_bytes(), ".json");
    let args = verify_artifact_args(
        wasm_file.path().to_str().unwrap(),
        &contract_id,
        fixture_file.path().to_str().unwrap(),
    );

    binary()
        .args(args)
        .arg("--json")
        .assert()
        .code(8)
        .stdout(predicate::str::contains("\"kind\": \"verify\""))
        .stdout(predicate::str::contains(
            "\"status\": \"INSUFFICIENT_DATA\"",
        ));

    binary()
        .args(args)
        .assert()
        .code(8)
        .stdout(predicate::str::contains("status: InsufficientData"))
        .stdout(predicate::str::contains(
            "no contract instance entry was returned",
        ));
}

#[test]
fn verify_failure_policy_can_ignore_a_mismatch() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let wasm_file = write_temp(&wasm, ".wasm");
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let fixture = instance_fixture([7u8; 32]);
    let fixture_file = write_temp(fixture.as_bytes(), ".json");
    let config = write_temp(b"ci:\n  fail_on: INSUFFICIENT_DATA\n", ".yml");
    let args = verify_artifact_args(
        wasm_file.path().to_str().unwrap(),
        &contract_id,
        fixture_file.path().to_str().unwrap(),
    );

    binary()
        .args(args)
        .arg("--config")
        .arg(config.path().to_str().unwrap())
        .assert()
        .success()
        .stdout(predicate::str::contains("status: Mismatch"));
}

#[test]
fn verify_failure_policy_can_fail_on_inconclusive_results_only() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let wasm_file = write_temp(&wasm, ".wasm");
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let fixture_file = write_temp(EMPTY_LEDGER_ENTRIES_FIXTURE.as_bytes(), ".json");
    let args = verify_artifact_args(
        wasm_file.path().to_str().unwrap(),
        &contract_id,
        fixture_file.path().to_str().unwrap(),
    );
    let ignore = write_temp(b"ci:\n  fail_on: MISMATCH\n", ".yml");
    binary()
        .args(args)
        .arg("--config")
        .arg(ignore.path().to_str().unwrap())
        .assert()
        .success();

    let fail = write_temp(b"ci:\n  fail_on: MISMATCH, INSUFFICIENT_DATA\n", ".yml");
    binary()
        .args(args)
        .arg("--config")
        .arg(fail.path().to_str().unwrap())
        .assert()
        .code(8);
}

#[test]
fn verify_failure_policy_rejects_unknown_statuses() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let wasm_file = write_temp(&wasm, ".wasm");
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let fixture_file = write_temp(EMPTY_LEDGER_ENTRIES_FIXTURE.as_bytes(), ".json");
    let config = write_temp(b"ci:\n  fail_on: MAYBE\n", ".yml");
    let args = verify_artifact_args(
        wasm_file.path().to_str().unwrap(),
        &contract_id,
        fixture_file.path().to_str().unwrap(),
    );
    binary()
        .args(args)
        .arg("--config")
        .arg(config.path().to_str().unwrap())
        .assert()
        .code(2)
        .stderr(predicate::str::contains("unknown verification status"));
}

#[test]
fn verify_interface_reports_a_match_against_a_fixture() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let fixture = format!(
        r#"{{"getLedgerEntries":{{"__sequence":[{{"entries":[{{"key":"","xdr":"{}"}}]}},{{"entries":[{{"key":"","xdr":"{}"}}]}}]}}}}"#,
        instance_xdr([7u8; 32]),
        code_xdr(&wasm, [7u8; 32])
    );
    let wasm_file = write_temp(&wasm, ".wasm");
    let fixture_file = write_temp(fixture.as_bytes(), ".json");
    let output = binary()
        .args([
            "verify",
            "interface",
            wasm_file.path().to_str().unwrap(),
            "--contract",
            &contract_id,
            "--rpc-fixture",
            fixture_file.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"interface_match\": true"))
        .stdout(predicate::str::contains(
            "\"source_verification\": \"not_performed\"",
        ))
        .stdout(predicate::str::contains("\"compatibility\""))
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(
        document["data"]["compatibility"]["policy_source"],
        "default"
    );
}

#[test]
fn verify_interface_dump_interface_writes_and_protects_the_file() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let fixture = deployment_fixture([7u8; 32], &wasm);
    let wasm_file = write_temp(&wasm, ".wasm");
    let fixture_file = write_temp(fixture.as_bytes(), ".json");
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("deployed-interface.json");
    let base_args = [
        "verify",
        "interface",
        wasm_file.path().to_str().unwrap(),
        "--contract",
        &contract_id,
        "--rpc-fixture",
        fixture_file.path().to_str().unwrap(),
    ];

    binary()
        .args(base_args)
        .arg("--dump-interface")
        .arg(&output)
        .arg("--json")
        .assert()
        .success();
    let saved: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&output).unwrap()).unwrap();
    let interface = observatory_interface::ContractInterface::from_wasm(&wasm).unwrap();
    let expected: serde_json::Value =
        serde_json::from_slice(&interface.canonical_json().unwrap()).unwrap();
    assert_eq!(saved, expected);

    std::fs::write(&output, "keep me").unwrap();
    binary()
        .args(base_args)
        .arg("--dump-interface")
        .arg(&output)
        .assert()
        .success()
        .stdout(predicate::str::contains("interface: identical"))
        .stderr(predicate::str::contains(
            "refusing to overwrite existing file",
        ));
    assert_eq!(std::fs::read_to_string(&output).unwrap(), "keep me");

    binary()
        .args(base_args)
        .arg("--dump-interface")
        .arg(&output)
        .arg("--force")
        .assert()
        .success();
    let replaced = std::fs::read_to_string(&output).unwrap();
    assert_ne!(replaced, "keep me");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&replaced).unwrap(),
        expected
    );

    // A dump failure is reported but does not change the verification exit code.
    let blocker = directory.path().join("not-a-directory");
    std::fs::write(&blocker, "file").unwrap();
    let blocked = blocker.join("nested.json");
    let mismatch_fixture = deployment_fixture(
        [7u8; 32],
        &module_with_spec(&[spec_function("goodbye", &[], None)]),
    );
    let mismatch_file = write_temp(mismatch_fixture.as_bytes(), ".json");
    binary()
        .args([
            "verify",
            "interface",
            wasm_file.path().to_str().unwrap(),
            "--contract",
            &contract_id,
            "--rpc-fixture",
            mismatch_file.path().to_str().unwrap(),
            "--dump-interface",
            blocked.to_str().unwrap(),
            "--json",
        ])
        .assert()
        .code(7)
        .stdout(predicate::str::contains("\"interface_match\": false"))
        .stderr(predicate::str::contains("cannot create dump directory"));

    // Without a fetched deployed interface there is nothing to dump; the
    // inconclusive verdict and exit code are unchanged.
    let empty_fixture = write_temp(EMPTY_LEDGER_ENTRIES_FIXTURE.as_bytes(), ".json");
    binary()
        .args([
            "verify",
            "interface",
            wasm_file.path().to_str().unwrap(),
            "--contract",
            &contract_id,
            "--rpc-fixture",
            empty_fixture.path().to_str().unwrap(),
            "--dump-interface",
            output.to_str().unwrap(),
        ])
        .assert()
        .code(8)
        .stdout(predicate::str::contains("interface: unknown"))
        .stderr(predicate::str::contains(
            "deployed interface is unavailable",
        ));
}

#[test]
fn deployment_compare_reports_identical_local_artifacts_as_matched() {
    let wasm = module_with_spec(&[spec_function("hello", &[], None)]);
    let left = write_temp(&wasm, ".wasm");
    let right = write_temp(&wasm, ".wasm");
    binary()
        .args([
            "deployment",
            "compare",
            "--left-wasm",
            left.path().to_str().unwrap(),
            "--right-wasm",
            right.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"kind\": \"deployment.compare\""))
        .stdout(predicate::str::contains("\"hash\": \"match\""))
        .stdout(predicate::str::contains("\"interface\": \"match\""));
}

#[test]
fn deployment_compare_separates_hash_from_interface_changes() {
    let wasm = module_with_spec(&[spec_function("hello", &[], None)]);
    let mut other = wasm.clone();
    other.extend(observatory_testutil::custom_section("build", b"different"));
    let left = write_temp(&wasm, ".wasm");
    let right = write_temp(&other, ".wasm");

    binary()
        .args([
            "deployment",
            "compare",
            "--left-wasm",
            left.path().to_str().unwrap(),
            "--right-wasm",
            right.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"hash\": \"mismatch\""))
        .stdout(predicate::str::contains("\"interface\": \"match\""));

    let changed = module_with_spec(&[spec_function("goodbye", &[], None)]);
    let changed_file = write_temp(&changed, ".wasm");
    binary()
        .args([
            "deployment",
            "compare",
            "--left-wasm",
            left.path().to_str().unwrap(),
            "--right-wasm",
            changed_file.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"interface\": \"mismatch\""))
        .stdout(predicate::str::contains("function::hello"));
}

#[test]
fn deployment_compare_accepts_two_rpc_fixtures() {
    let wasm = module_with_spec(&[spec_function("hello", &[], None)]);
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let left_fixture = deployment_fixture([7u8; 32], &wasm);
    let right_fixture = deployment_fixture([7u8; 32], &wasm);
    let left = write_temp(left_fixture.as_bytes(), ".json");
    let right = write_temp(right_fixture.as_bytes(), ".json");
    binary()
        .args([
            "deployment",
            "compare",
            "--contract",
            &contract_id,
            "--left-fixture",
            left.path().to_str().unwrap(),
            "--right-fixture",
            right.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"hash\": \"match\""))
        .stdout(predicate::str::contains("\"interface\": \"match\""));
}

#[test]
fn deployment_manifest_reports_per_contract_and_summary_verdicts() {
    let wasm = module_with_spec(&[spec_function("hello", &[], None)]);
    let other = module_with_spec(&[spec_function("goodbye", &[], None)]);
    let left = write_temp(&wasm, ".wasm");
    let right = write_temp(&wasm, ".wasm");
    let changed = write_temp(&other, ".wasm");
    let manifest = serde_json::json!({
        "version": 1,
        "contracts": [
            {
                "name": "same",
                "left": { "wasm": left.path().to_string_lossy() },
                "right": { "wasm": right.path().to_string_lossy() }
            },
            {
                "name": "changed",
                "left": { "wasm": left.path().to_string_lossy() },
                "right": { "wasm": changed.path().to_string_lossy() }
            }
        ]
    })
    .to_string();
    let file = write_temp(manifest.as_bytes(), ".json");

    binary()
        .args([
            "deployment",
            "manifest",
            file.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "\"kind\": \"deployment.manifest\"",
        ))
        .stdout(predicate::str::contains("\"name\": \"same\""))
        .stdout(predicate::str::contains("\"name\": \"changed\""))
        .stdout(predicate::str::contains("\"matched\": 1"))
        .stdout(predicate::str::contains("\"mismatched\": 1"))
        .stdout(predicate::str::contains("\"hash\": \"mismatch\""))
        .stdout(predicate::str::contains("\"interface\": \"mismatch\""));
}

#[test]
fn deployment_manifest_compares_rpc_fixture_contracts() {
    let wasm = module_with_spec(&[spec_function("hello", &[], None)]);
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let left_fixture = deployment_fixture([7u8; 32], &wasm);
    let right_fixture = deployment_fixture([7u8; 32], &wasm);
    let left = write_temp(left_fixture.as_bytes(), ".json");
    let right = write_temp(right_fixture.as_bytes(), ".json");
    let manifest = serde_json::json!({
        "version": 1,
        "contracts": [{
            "name": "deployed",
            "contract": contract_id,
            "left": { "fixture": left.path().to_string_lossy(), "network": "mainnet" },
            "right": { "fixture": right.path().to_string_lossy(), "network": "testnet" }
        }]
    })
    .to_string();
    let file = write_temp(manifest.as_bytes(), ".json");

    binary()
        .args([
            "deployment",
            "manifest",
            file.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"total\": 1"))
        .stdout(predicate::str::contains("\"matched\": 1"))
        .stdout(predicate::str::contains("\"contract_id\":"))
        .stdout(predicate::str::contains("\"hash\": \"match\""))
        .stdout(predicate::str::contains("\"interface\": \"match\""));
}

#[test]
fn deployment_manifest_rejects_invalid_entries_before_rpc() {
    let manifest = r#"{"version":1,"contracts":[{"name":"token","left":{"fixture":"missing.json"},"right":{"wasm":"artifact.wasm"}}]}"#;
    let file = write_temp(manifest.as_bytes(), ".json");

    binary()
        .args([
            "deployment",
            "manifest",
            file.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .failure()
        .stdout(predicate::str::contains(
            "contracts[0].left.fixture requires `contract`",
        ));
}

#[test]
fn deployment_manifest_keeps_results_when_one_entry_fails() {
    let wasm = module_with_spec(&[spec_function("hello", &[], None)]);
    let left = write_temp(&wasm, ".wasm");
    let right = write_temp(&wasm, ".wasm");
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let manifest = serde_json::json!({
        "version": 1,
        "contracts": [
            {
                "name": "ok",
                "left": { "wasm": left.path().to_string_lossy() },
                "right": { "wasm": right.path().to_string_lossy() }
            },
            {
                "name": "broken",
                "contract": contract_id,
                "left": { "fixture": "does-not-exist-wave12.json" },
                "right": { "wasm": right.path().to_string_lossy() }
            }
        ]
    })
    .to_string();
    let file = write_temp(manifest.as_bytes(), ".json");

    binary()
        .args([
            "deployment",
            "manifest",
            file.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"matched\": 1"))
        .stdout(predicate::str::contains("\"errors\": 1"))
        .stdout(predicate::str::contains("\"name\": \"ok\""))
        .stdout(predicate::str::contains("\"name\": \"broken\""))
        .stdout(predicate::str::contains("\"error\":"));
}

fn metadata_module() -> Vec<u8> {
    use stellar_xdr::{
        Limits, ScEnvMetaEntry, ScEnvMetaEntryInterfaceVersion, ScMetaEntry, ScMetaV0, WriteXdr,
    };
    let mut module = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let env = ScEnvMetaEntry::ScEnvMetaKindInterfaceVersion(ScEnvMetaEntryInterfaceVersion {
        protocol: 22,
        pre_release: 0,
    });
    module.extend(observatory_testutil::custom_section(
        observatory_wasm::CONTRACT_ENV_META_SECTION,
        &env.to_xdr(Limits::none()).unwrap(),
    ));
    let metadata = [
        ScMetaEntry::ScMetaV0(ScMetaV0 {
            key: "rsver".try_into().unwrap(),
            val: "1.85.0".try_into().unwrap(),
        }),
        ScMetaEntry::ScMetaV0(ScMetaV0 {
            key: "dep:serde".try_into().unwrap(),
            val: "1.0.200".try_into().unwrap(),
        }),
    ];
    let mut payload = Vec::new();
    for entry in metadata {
        payload.extend(entry.to_xdr(Limits::none()).unwrap());
    }
    module.extend(observatory_testutil::custom_section(
        observatory_wasm::CONTRACT_META_SECTION,
        &payload,
    ));
    module
}

#[test]
fn repro_reports_dependency_metadata_deterministically() {
    let wasm = metadata_module();
    let file = write_temp(&wasm, ".wasm");
    let path = file.path().to_str().unwrap();
    binary()
        .args([
            "repro",
            path,
            "--dependencies",
            "--reference",
            path,
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"kind\": \"repro.dependencies\""))
        .stdout(predicate::str::contains("\"name\": \"serde\""))
        .stdout(predicate::str::contains("\"version\": \"1.0.200\""))
        .stdout(predicate::str::contains("\"state\": \"match\""));
}

#[test]
fn repro_reports_metadata_without_claiming_source_reproduction() {
    let wasm = metadata_module();
    let file = write_temp(&wasm, ".wasm");
    let path = file.path().to_str().unwrap();
    binary()
        .args(["repro", path, "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"kind\": \"repro\""))
        .stdout(predicate::str::contains("\"protocol\": 22"))
        .stdout(predicate::str::contains("\"rsver\""))
        .stdout(predicate::str::contains("\"state\": \"not_compared\""))
        .stdout(predicate::str::contains(
            "\"source_reproduction\": \"not_performed\"",
        ));

    binary()
        .args(["repro", path, "--reference", path, "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"state\": \"match\""));
}

#[test]
fn repro_sbom_is_valid_json_and_marks_absent_data() {
    let wasm = metadata_module();
    let file = write_temp(&wasm, ".wasm");
    let path = file.path().to_str().unwrap();
    let output = binary()
        .args(["repro", path, "--sbom", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"kind\": \"repro.sbom\""))
        .stdout(predicate::str::contains(
            "\"format\": \"observatory-sbom/1\"",
        ))
        .stdout(predicate::str::contains("\"algorithm\": \"sha256\""))
        .stdout(predicate::str::contains("\"dependencies\""))
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(document["data"]["component"]["name"].is_null());
    assert_eq!(document["data"]["dependencies"][0]["name"], "serde");
    assert!(document["data"]["component"]["version"].is_null());
    assert_eq!(
        document["data"]["unavailable"],
        serde_json::json!(["component.name", "component.version"])
    );
}

#[test]
fn repro_sbom_cyclonedx_is_deterministic_and_maps_dependencies() {
    let wasm = metadata_module();
    let file = write_temp(&wasm, ".wasm");
    let path = file.path().to_str().unwrap();
    let run = || {
        binary()
            .args([
                "repro",
                path,
                "--sbom",
                "--sbom-format",
                "cyclonedx",
                "--json",
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone()
    };
    let first = run();
    let second = run();
    assert_eq!(first, second);

    let document: serde_json::Value = serde_json::from_slice(&first).unwrap();
    assert_eq!(document["kind"], "repro.sbom.cyclonedx");
    assert_eq!(document["data"]["bomFormat"], "CycloneDX");
    assert_eq!(document["data"]["specVersion"], "1.5");
    assert_eq!(
        document["data"]["metadata"]["component"]["type"],
        "application"
    );
    assert_eq!(document["data"]["components"][0]["name"], "serde");
    assert_eq!(
        document["data"]["components"][0]["purl"],
        "pkg:cargo/serde@1.0.200"
    );

    // The existing format remains the default.
    binary()
        .args(["repro", path, "--sbom", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"kind\": \"repro.sbom\""))
        .stdout(predicate::str::contains(
            "\"format\": \"observatory-sbom/1\"",
        ));

    binary()
        .args(["repro", path, "--sbom-format", "cyclonedx"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("requires `--sbom`"));
}

#[test]
fn diff_markdown_renders_severity_sections() {
    let old = write_temp(
        &module_with_spec(&[spec_function("a", &[], None), spec_function("b", &[], None)]),
        ".wasm",
    );
    let new = write_temp(&module_with_spec(&[spec_function("a", &[], None)]), ".wasm");
    binary()
        .args([
            "diff",
            old.path().to_str().unwrap(),
            new.path().to_str().unwrap(),
            "--markdown",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("# Interface diff"))
        .stdout(predicate::str::contains("## Breaking"))
        .stdout(predicate::str::contains("`function::b`"));
}

#[test]
fn diff_breaking_only_filters_human_output_and_keeps_summary_counts() {
    let old = write_temp(
        &module_with_spec(&[spec_function("a", &[], None), spec_function("b", &[], None)]),
        ".wasm",
    );
    let new = write_temp(
        &module_with_spec(&[
            spec_function("a", &[], None),
            spec_function("fresh", &[], None),
        ]),
        ".wasm",
    );
    binary()
        .args([
            "diff",
            old.path().to_str().unwrap(),
            new.path().to_str().unwrap(),
            "--breaking-only",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "changes: 1 breaking, 1 non-breaking, 0 informational",
        ))
        .stdout(predicate::str::contains("function::b"))
        .stdout(predicate::str::contains("function::fresh").not());
}

#[test]
fn diff_breaking_only_markdown_omits_non_breaking_sections() {
    let old = write_temp(
        &module_with_spec(&[spec_function("a", &[], None), spec_function("b", &[], None)]),
        ".wasm",
    );
    let new = write_temp(
        &module_with_spec(&[
            spec_function("a", &[], None),
            spec_function("fresh", &[], None),
        ]),
        ".wasm",
    );
    binary()
        .args([
            "diff",
            old.path().to_str().unwrap(),
            new.path().to_str().unwrap(),
            "--markdown",
            "--breaking-only",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("- Non-breaking: 1"))
        .stdout(predicate::str::contains("## Breaking"))
        .stdout(predicate::str::contains("`function::b`"))
        .stdout(predicate::str::contains("function::fresh").not())
        .stdout(predicate::str::contains("## Non-breaking").not());
}

#[test]
fn diff_breaking_only_json_filters_changes_but_keeps_full_summary() {
    let old = write_temp(
        &module_with_spec(&[spec_function("a", &[], None), spec_function("b", &[], None)]),
        ".wasm",
    );
    let new = write_temp(
        &module_with_spec(&[
            spec_function("a", &[], None),
            spec_function("fresh", &[], None),
        ]),
        ".wasm",
    );
    let output = binary()
        .args([
            "diff",
            old.path().to_str().unwrap(),
            new.path().to_str().unwrap(),
            "--json",
            "--breaking-only",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let document: Value = serde_json::from_slice(&output).expect("valid JSON");
    let changes = document["data"]["changes"]
        .as_array()
        .expect("changes array");
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0]["path"], "function::b");
    assert_eq!(changes[0]["severity"], "breaking");
    let summary = &document["data"]["summary"];
    assert_eq!(summary["total"], 2);
    assert_eq!(summary["breaking"], 1);
    assert_eq!(summary["non_breaking"], 1);
    assert_eq!(summary["informational"], 0);
}

#[test]
fn config_file_selects_compatibility_policy() {
    let old = write_temp(
        &module_with_spec(&[spec_function("a", &[], None), spec_function("b", &[], None)]),
        ".wasm",
    );
    let new = write_temp(&module_with_spec(&[spec_function("a", &[], None)]), ".wasm");
    let config = write_temp(
        b"analysis:\n  compatibility:\n    policy: lenient\n",
        ".yml",
    );
    binary()
        .args([
            "compat",
            old.path().to_str().unwrap(),
            new.path().to_str().unwrap(),
            "--config",
            config.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"status\": \"compatible\""));

    // The same change is incompatible under the default strict policy.
    binary()
        .args([
            "compat",
            old.path().to_str().unwrap(),
            new.path().to_str().unwrap(),
        ])
        .assert()
        .code(6);
}

#[test]
fn policy_file_selects_rules_and_echoes_the_resolved_policy() {
    let old = write_temp(
        &module_with_spec(&[spec_function("a", &[], None), spec_function("b", &[], None)]),
        ".wasm",
    );
    let new = write_temp(&module_with_spec(&[spec_function("a", &[], None)]), ".wasm");
    let lenient = write_temp(
        b"function_removal_is_breaking: false\n\
          signature_change_is_breaking: false\n\
          type_removal_is_breaking: false\n\
          type_change_is_breaking: false\n\
          event_removal_is_breaking: false\n\
          event_change_is_breaking: false\n",
        ".yml",
    );
    let output = binary()
        .args([
            "compat",
            old.path().to_str().unwrap(),
            new.path().to_str().unwrap(),
            "--policy-file",
            lenient.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"status\": \"compatible\""))
        .stdout(predicate::str::contains("\"function_removed\": \"note\""))
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(
        document["data"]["policy_source"],
        lenient.path().to_str().unwrap()
    );

    let invalid = write_temp(b"function_removal_is_breaking: sometimes\n", ".yml");
    binary()
        .args([
            "compat",
            old.path().to_str().unwrap(),
            new.path().to_str().unwrap(),
            "--policy-file",
            invalid.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("function_removal_is_breaking"))
        .stdout(predicate::str::contains("\"code\":\"invalid_input\""));
}

#[test]
fn compat_reports_distinct_policy_sources_for_default_profile_file_and_config() {
    let old = write_temp(
        &module_with_spec(&[spec_function("a", &[], None), spec_function("b", &[], None)]),
        ".wasm",
    );
    let new = write_temp(&module_with_spec(&[spec_function("a", &[], None)]), ".wasm");
    let old_path = old.path().to_str().unwrap();
    let new_path = new.path().to_str().unwrap();

    let directory = tempfile::tempdir().unwrap();
    let output = binary()
        .current_dir(directory.path())
        .args(["compat", old_path, new_path, "--json"])
        .assert()
        .code(6)
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(document["data"]["policy_source"], "default");

    let profile_config = config_fixture();
    let output = binary()
        .args([
            "compat",
            old_path,
            new_path,
            "--config",
            profile_config.path().to_str().unwrap(),
            "--profile",
            "testnet",
            "--json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(document["data"]["policy_source"], "testnet");

    let config = write_temp(
        b"analysis:\n  compatibility:\n    policy: lenient\n",
        ".yml",
    );
    let output = binary()
        .args([
            "compat",
            old_path,
            new_path,
            "--config",
            config.path().to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(
        document["data"]["policy_source"],
        config.path().to_str().unwrap()
    );
}

fn config_fixture() -> tempfile::NamedTempFile {
    write_temp(
        b"project:\n  name: demo\n  network: testnet\n\
          analysis:\n  compatibility:\n    policy: strict\n\
          rpc:\n  endpoint: https://base.example.org/rpc?api_key=SECRETBASE\n  connect_timeout_secs: 4\n  read_timeout_secs: 9\n  max_response_bytes: 4096\n\
          api:\n  require_auth: false\n  rate_limit:\n    limit: 7\n    window_secs: 20\n  route_limits:\n    /api/v1/contracts/inspect:\n      limit: 2\n      window_secs: 10\n  cors:\n    allowed_origins:\n      - https://app.example.com\n\
          ci:\n  fail_on: MISMATCH\n\
          profile: testnet\n\
          profiles:\n  testnet:\n    endpoint: https://testnet.example.org/rpc?token=SECRETTOKEN\n    policy: lenient\n  public:\n    endpoint: https://public.example.org\n    policy: strict\n",
        ".yml",
    )
}

#[test]
fn config_show_renders_text_and_json_for_selected_profile() {
    let config = config_fixture();
    let path = config.path().to_str().unwrap();
    binary()
        .args(["config", "show", "--config", path, "--profile", "testnet"])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!("config: {path}")))
        .stdout(predicate::str::contains("profile: testnet"))
        .stdout(predicate::str::contains("project.name: demo"))
        .stdout(predicate::str::contains("project.network: testnet"))
        .stdout(predicate::str::contains(
            "analysis.compatibility.policy: lenient",
        ))
        .stdout(predicate::str::contains(
            "rpc.endpoint: https://testnet.example.org/rpc?token=***",
        ))
        .stdout(predicate::str::contains("rpc.connect_timeout_secs: 4"))
        .stdout(predicate::str::contains("rpc.read_timeout_secs: 9"))
        .stdout(predicate::str::contains("rpc.max_response_bytes: 4096"))
        .stdout(predicate::str::contains("api.require_auth: false"))
        .stdout(predicate::str::contains("api.rate_limit: 7/20s"))
        .stdout(predicate::str::contains(
            "api.route_limits[/api/v1/contracts/inspect]: 2/10s",
        ))
        .stdout(predicate::str::contains(
            "api.cors.allowed_origins: https://app.example.com",
        ))
        .stdout(predicate::str::contains("ci.fail_on: MISMATCH"))
        .stdout(predicate::str::contains("SECRET").not());

    let output = binary()
        .env("OBSERVATORY_API_KEY", "supersecret-env-value")
        .env("SCO_API_KEY", "supersecret-env-value")
        .args([
            "config",
            "show",
            "--config",
            path,
            "--profile",
            "testnet",
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"kind\": \"config.show\""))
        .stdout(predicate::str::contains("SECRET").not())
        .stdout(predicate::str::contains("supersecret-env-value").not())
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let data = &document["data"];
    assert_eq!(data["config_path"], path);
    assert_eq!(data["profile"], "testnet");
    assert_eq!(data["project"]["name"], "demo");
    assert_eq!(data["project"]["network"], "testnet");
    assert_eq!(data["analysis"]["compatibility_policy"], "lenient");
    assert_eq!(
        data["rpc"]["endpoint"],
        "https://testnet.example.org/rpc?token=***"
    );
    assert_eq!(data["rpc"]["connect_timeout_secs"], 4);
    assert_eq!(data["rpc"]["read_timeout_secs"], 9);
    assert_eq!(data["rpc"]["max_response_bytes"], 4096);
    assert_eq!(data["api"]["require_auth"], false);
    assert_eq!(data["api"]["rate_limit"]["limit"], 7);
    assert_eq!(data["api"]["rate_limit"]["window_secs"], 20);
    assert_eq!(
        data["api"]["route_limits"]["/api/v1/contracts/inspect"]["limit"],
        2
    );
    assert_eq!(
        data["api"]["route_limits"]["/api/v1/contracts/inspect"]["window_secs"],
        10
    );
    assert_eq!(
        data["api"]["cors"]["allowed_origins"],
        serde_json::json!(["https://app.example.com"])
    );
    assert_eq!(data["ci"]["fail_on"], serde_json::json!(["MISMATCH"]));
}

#[test]
fn config_show_applies_env_overrides_below_cli_profile_flag() {
    let config = config_fixture();
    let path = config.path().to_str().unwrap();
    let output = binary()
        .env("OBSERVATORY_PROFILE", "testnet")
        .env("OBSERVATORY_NETWORK", "public")
        .env("OBSERVATORY_RPC_ENDPOINT", "https://env.example.org/rpc")
        .env("OBSERVATORY_RPC_CONNECT_TIMEOUT_SECS", "11")
        .env("OBSERVATORY_RPC_READ_TIMEOUT_SECS", "22")
        .env("OBSERVATORY_API_REQUIRE_AUTH", "true")
        .env("OBSERVATORY_API_RATE_LIMIT", "99")
        .env("OBSERVATORY_API_RATE_WINDOW_SECS", "45")
        .env("OBSERVATORY_CI_FAIL_ON", "ERROR, MISMATCH")
        .args(["config", "show", "--config", path, "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let data = &document["data"];
    assert_eq!(data["profile"], "testnet");
    assert_eq!(data["project"]["network"], "public");
    assert_eq!(data["analysis"]["compatibility_policy"], "lenient");
    assert_eq!(data["rpc"]["endpoint"], "https://env.example.org/rpc");
    assert_eq!(data["rpc"]["connect_timeout_secs"], 11);
    assert_eq!(data["rpc"]["read_timeout_secs"], 22);
    assert_eq!(data["api"]["require_auth"], serde_json::json!(true));
    assert_eq!(data["api"]["rate_limit"]["limit"], 99);
    assert_eq!(data["api"]["rate_limit"]["window_secs"], 45);
    assert_eq!(
        data["ci"]["fail_on"],
        serde_json::json!(["ERROR", "MISMATCH"])
    );

    // The explicit --profile flag outranks OBSERVATORY_PROFILE.
    let output = binary()
        .env("OBSERVATORY_PROFILE", "testnet")
        .args([
            "config",
            "show",
            "--config",
            path,
            "--profile",
            "public",
            "--json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let data = &document["data"];
    assert_eq!(data["profile"], "public");
    assert_eq!(data["analysis"]["compatibility_policy"], "strict");
}

#[test]
fn config_show_rejects_invalid_env_override_by_name() {
    let config = config_fixture();
    let path = config.path().to_str().unwrap();
    binary()
        .env("OBSERVATORY_RPC_ENDPOINT", "not-a-url")
        .args(["config", "show", "--config", path])
        .assert()
        .failure()
        .stderr(predicate::str::contains("OBSERVATORY_RPC_ENDPOINT"));

    binary()
        .env("OBSERVATORY_API_API_KEY", "unrelated-secret")
        .env("OBSERVATORY_API_REQUIRE_AUTH", "maybe")
        .args(["config", "show", "--config", path])
        .assert()
        .failure()
        .stderr(predicate::str::contains("OBSERVATORY_API_REQUIRE_AUTH"))
        .stderr(predicate::str::contains("unrelated-secret").not());
}

#[test]
fn config_show_changes_when_switching_profiles() {
    let config = config_fixture();
    let path = config.path().to_str().unwrap();
    let output = binary()
        .args([
            "config",
            "show",
            "--config",
            path,
            "--profile",
            "public",
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("SECRET").not())
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let data = &document["data"];
    assert_eq!(data["profile"], "public");
    assert_eq!(data["analysis"]["compatibility_policy"], "strict");
    assert_eq!(data["rpc"]["endpoint"], "https://public.example.org");
    assert_eq!(data["rpc"]["connect_timeout_secs"], 4);
}

#[test]
fn config_show_reports_defaults_without_a_config_file() {
    let directory = tempfile::tempdir().unwrap();
    binary()
        .current_dir(directory.path())
        .args(["config", "show"])
        .assert()
        .success()
        .stdout(predicate::str::contains("config: <built-in defaults>"))
        .stdout(predicate::str::contains("profile: <none>"))
        .stdout(predicate::str::contains("project.network: testnet"))
        .stdout(predicate::str::contains(
            "analysis.compatibility.policy: strict",
        ))
        .stdout(predicate::str::contains("rpc.connect_timeout_secs: 10"))
        .stdout(predicate::str::contains("rpc.read_timeout_secs: 30"))
        .stdout(predicate::str::contains("rpc.max_response_bytes: 8388608"))
        .stdout(predicate::str::contains("api.require_auth: true"))
        .stdout(predicate::str::contains("api.rate_limit: 120/60s"));

    let output = binary()
        .current_dir(directory.path())
        .args(["config", "show", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let data = &document["data"];
    assert!(data["config_path"].is_null());
    assert!(data["profile"].is_null());
    assert!(data["rpc"]["endpoint"].is_null());
    assert_eq!(data["api"]["rate_limit"]["limit"], 120);
}

#[test]
fn config_show_reports_key_limits_and_key_store_path() {
    let file = write_temp(
        b"api:\n  key_limits:\n    abcdef:\n      limit: 5\n      window_secs: 60\n  key_store_path: state/keys.json\n",
        ".yml",
    );
    let path = file.path().to_str().unwrap();
    binary()
        .args(["config", "show", "--config", path])
        .assert()
        .success()
        .stdout(predicate::str::contains("api.key_limits[abcdef]: 5/60s"))
        .stdout(predicate::str::contains(
            "api.key_store_path: state/keys.json",
        ));
    binary()
        .args(["config", "show", "--config", path, "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"key_limits\""))
        .stdout(predicate::str::contains("state/keys.json"));
}

struct ApiServer {
    child: std::process::Child,
}

impl Drop for ApiServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[allow(clippy::zombie_processes)] // ApiServer::drop waits on the success path.
fn spawn_api_server(config: &str, extra_args: &[&str]) -> (ApiServer, String) {
    let mut command =
        std::process::Command::new(assert_cmd::cargo::cargo_bin!("stellar-contract-platform"));
    command
        .arg("api")
        .arg("serve")
        .arg("--config")
        .arg(config)
        .arg("--bind")
        .arg("127.0.0.1:0")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    for arg in extra_args {
        command.arg(arg);
    }
    let mut child = command.spawn().expect("spawn api server");
    let mut reader = std::io::BufReader::new(child.stderr.take().expect("piped stderr"));
    let mut line = String::new();
    loop {
        line.clear();
        let read = std::io::BufRead::read_line(&mut reader, &mut line).expect("read stderr");
        if read == 0 {
            let status = child.wait().expect("wait for child");
            panic!("api server exited early: {status}");
        }
        if let Some(addr) = line
            .trim()
            .strip_prefix("stellar-contract-platform API listening on http://")
        {
            return (ApiServer { child }, addr.to_string());
        }
    }
}

fn http_request(addr: &str, request: &str) -> String {
    use std::io::Read;
    let mut stream = std::net::TcpStream::connect(addr).expect("connect api");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    stream.write_all(request.as_bytes()).expect("write request");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    response
}

#[test]
fn api_serve_enforces_configured_key_limits() {
    let file = write_temp(
        b"api:\n  key_limits:\n    limited:\n      limit: 1\n      window_secs: 60\n",
        ".yml",
    );
    let (_server, addr) = spawn_api_server(
        file.path().to_str().unwrap(),
        &["--key", "admin:sco_limited_secret1"],
    );
    let request = "GET /api/v1/me HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer sco_limited_secret1\r\nConnection: close\r\n\r\n";
    let first = http_request(&addr, request);
    assert!(first.starts_with("HTTP/1.1 200 OK"), "{first}");
    let second = http_request(&addr, request);
    assert!(
        second.starts_with("HTTP/1.1 429 Too Many Requests"),
        "{second}"
    );
    assert!(second.contains("Retry-After: "), "{second}");
}

#[test]
fn api_serve_persists_keys_across_restart_and_rejects_corrupt_store() {
    let directory = tempfile::tempdir().unwrap();
    let store_path = directory.path().join("keys.json");
    let config_path = directory.path().join("observatory.yml");
    let store_for_yaml = store_path.to_string_lossy().replace('\\', "/");
    std::fs::write(
        &config_path,
        format!("api:\n  key_store_path: {store_for_yaml}\n"),
    )
    .unwrap();
    let config_str = config_path.to_str().unwrap();

    let created_plaintext = {
        let (_server, addr) = spawn_api_server(config_str, &["--key", "admin:sco_admin_seed"]);
        let body = r#"{"label":"persisted","role":"viewer"}"#;
        let request = format!(
            "POST /api/v1/keys HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer sco_admin_seed\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let response = http_request(&addr, &request);
        assert!(response.starts_with("HTTP/1.1 201"), "{response}");
        let body = response.split_once("\r\n\r\n").unwrap().1;
        let document: Value = serde_json::from_str(body).unwrap();
        document["data"]["plaintext"].as_str().unwrap().to_string()
    };

    let (_server, addr) = spawn_api_server(config_str, &["--key", "admin:sco_admin_seed"]);
    let request = format!(
        "GET /api/v1/me HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {created_plaintext}\r\nConnection: close\r\n\r\n"
    );
    let response = http_request(&addr, &request);
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    drop(_server);

    std::fs::write(&store_path, "not json").unwrap();
    binary()
        .args([
            "api",
            "serve",
            "--config",
            config_str,
            "--bind",
            "127.0.0.1:0",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("invalid key store"));
}

#[test]
fn api_serve_rejects_unknown_route_limit_keys() {
    let file = write_temp(
        b"api:\n  route_limits:\n    /api/v1/contracts/inspct:\n      limit: 1\n      window_secs: 60\n",
        ".yml",
    );
    binary()
        .args([
            "api",
            "serve",
            "--config",
            file.path().to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("/api/v1/contracts/inspct"))
        .stderr(predicate::str::contains("valid routes"));
}

#[test]
fn config_show_reports_missing_explicit_file_consistently() {
    let directory = tempfile::tempdir().unwrap();
    let missing = directory.path().join("missing.yml");
    binary()
        .args(["config", "show", "--config", missing.to_str().unwrap()])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("cannot read"));
}

#[test]
fn schema_command_prints_every_report_schema_byte_identically() {
    let schema_dir = format!("{}/../../docs/schemas", env!("CARGO_MANIFEST_DIR"));
    let mut kinds: Vec<String> = std::fs::read_dir(&schema_dir)
        .expect("read docs/schemas")
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter_map(|name| name.strip_suffix(".schema.json").map(str::to_string))
        .filter(|kind| kind != "interface")
        .collect();
    kinds.sort_unstable();

    let list = binary()
        .args(["schema", "--list"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert_eq!(
        String::from_utf8(list).expect("utf-8 list"),
        kinds
            .iter()
            .map(|kind| format!("{kind}\n"))
            .collect::<String>(),
        "schema --list must match the report schemas on disk"
    );

    for kind in &kinds {
        let expected = std::fs::read_to_string(format!("{schema_dir}/{kind}.schema.json"))
            .unwrap_or_else(|error| panic!("cannot read schema `{kind}`: {error}"));
        let output = binary()
            .args(["schema", kind])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        assert_eq!(
            String::from_utf8(output).expect("utf-8 schema"),
            expected,
            "bundled schema for `{kind}` differs from docs/schemas"
        );
    }
}

#[test]
fn schema_command_rejects_unknown_and_missing_kinds_listing_valid_kinds() {
    let list = binary()
        .args(["schema", "--list"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let listed = String::from_utf8(list).expect("utf-8 list");
    let valid = listed.lines().collect::<Vec<_>>().join(", ");

    binary()
        .args(["schema", "not-a-kind"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("unknown schema kind `not-a-kind`"))
        .stderr(predicate::str::contains(&valid));

    binary()
        .args(["schema"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("schema requires a report kind"))
        .stderr(predicate::str::contains(&valid));
}

#[test]
fn schema_command_does_not_require_a_config_file() {
    let directory = tempfile::tempdir().expect("temp dir");
    binary()
        .current_dir(directory.path())
        .args(["schema", "inspect"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "\"kind\": { \"const\": \"inspect\" }",
        ));
}

#[test]
fn verify_compare_classifies_sdk_versions_under_a_policy() {
    let left = write_temp(br#"{"rssdkver":"22.0.0","rsver":"1.85.0"}"#, ".json");
    let right = write_temp(br#"{"rssdkver":"22.0.1","rsver":"1.86.0"}"#, ".json");
    let unparsable = write_temp(br#"{"rssdkver":"nightly","rsver":"1.86.0"}"#, ".json");
    let left = left.path().to_str().unwrap();
    let right = right.path().to_str().unwrap();
    let unparsable = unparsable.path().to_str().unwrap();

    let output = binary()
        .args(["verify", "compare", left, right, "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(document["data"]["equal"], false);
    assert_eq!(document["data"]["sdk_version"]["classification"], "patch");
    assert_eq!(document["data"]["sdk_version"]["same_major"], true);
    assert_eq!(document["data"]["sdk_version"]["same_minor"], true);
    assert_eq!(document["data"]["sdk_version"]["policy"], "exact");
    assert_eq!(document["data"]["sdk_version"]["compatible"], false);
    assert_eq!(document["data"]["sdk_version"]["left_parsed"]["patch"], 0);
    assert_eq!(document["data"]["sdk_version"]["right_parsed"]["patch"], 1);

    binary()
        .args([
            "verify",
            "compare",
            left,
            right,
            "--sdk-policy",
            "patch",
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"classification\": \"patch\""))
        .stdout(predicate::str::contains("\"policy\": \"patch\""))
        .stdout(predicate::str::contains("\"compatible\": true"));

    binary()
        .args(["verify", "compare", left, right, "--sdk-policy", "minor"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "sdk_version: Patch (compatible: true",
        ));

    binary()
        .args(["verify", "compare", left, right, "--sdk-policy", "bogus"])
        .assert()
        .code(2);

    let output = binary()
        .args(["verify", "compare", left, unparsable, "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(document["data"]["sdk_version"]["classification"], "unknown");
    assert!(document["data"]["sdk_version"]["right_parsed"].is_null());
    assert_eq!(document["data"]["differences"].as_array().unwrap().len(), 2);
}

#[test]
fn audit_rules_lists_every_rule_in_text_and_json() {
    let text = binary()
        .args(["audit", "rules"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Audit rules:"))
        .stdout(predicate::str::contains(
            "artifact.no-code\tWARN\tstable\tModule contains no code section",
        ))
        .stdout(predicate::str::contains(
            "artifact.memory64\tWARN\texperimental\t",
        ))
        .stdout(predicate::str::contains("27 rules (15 experimental)"))
        .get_output()
        .stdout
        .clone();
    let quiet = binary()
        .args(["audit", "rules", "--quiet"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Audit rules:").not())
        .stdout(predicate::str::contains("27 rules").not())
        .stdout(predicate::str::contains("artifact.no-code\tWARN\tstable"))
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8(text).unwrap();
    for id in observatory_audit::RULE_IDS {
        assert_eq!(
            text.lines()
                .filter(|line| line.split('\t').next() == Some(*id))
                .count(),
            1,
            "rule `{id}` must appear once in text output"
        );
    }
    assert!(quiet.len() < text.len());

    let first = binary()
        .args(["audit", "rules", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let second = binary()
        .args(["audit", "rules", "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert_eq!(first, second, "JSON rules output must be deterministic");
    let document: serde_json::Value = serde_json::from_slice(&first).unwrap();
    assert_eq!(document["kind"], "audit.rules");
    let rules = document["data"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), observatory_audit::RULE_IDS.len());
    let ids: Vec<&str> = rules
        .iter()
        .map(|rule| rule["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, observatory_audit::RULE_IDS);
    for rule in rules {
        let id = rule["id"].as_str().unwrap();
        assert_eq!(
            rule["experimental"].as_bool().unwrap(),
            observatory_audit::EXPERIMENTAL_RULE_IDS.contains(&id)
        );
    }
}

#[test]
fn verify_batch_recursive_discovers_sorted_artifacts_and_honours_depth() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let fixture = instance_fixture([7u8; 32]);
    let fixture_file = write_temp(fixture.as_bytes(), ".json");
    let fixture_path = fixture_file.path().to_str().unwrap();

    let root = tempfile::tempdir().unwrap();
    for relative in [
        "b.wasm",
        "a.wasm",
        "nested/c.wasm",
        "nested/deep/d.wasm",
        ".hidden/ignored.wasm",
        "target/ignored.wasm",
        "node_modules/ignored.wasm",
        "notes.txt",
    ] {
        let path = root.path().join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &wasm).unwrap();
    }

    let output = binary()
        .args([
            "verify",
            "batch",
            "--recursive",
            root.path().to_str().unwrap(),
            "--contract",
            &contract_id,
            "--rpc-fixture",
            fixture_path,
            "--json",
        ])
        .assert()
        .code(7)
        .stdout(predicate::str::contains("\"kind\": \"verify.batch\""))
        .stdout(predicate::str::contains("\"total\": 4"))
        .stdout(predicate::str::contains("\"mismatched\": 4"))
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let results = document["data"]["results"].as_array().unwrap();
    let suffixes: Vec<String> = results
        .iter()
        .map(|result| {
            let artifact = result["artifact"].as_str().unwrap().replace('\\', "/");
            artifact
                .rsplit_once("/")
                .map(|(_, tail)| tail.to_string())
                .unwrap()
        })
        .collect();
    assert_eq!(suffixes, ["a.wasm", "b.wasm", "c.wasm", "d.wasm"]);

    let output = binary()
        .args([
            "verify",
            "batch",
            "--recursive",
            root.path().to_str().unwrap(),
            "--contract",
            &contract_id,
            "--rpc-fixture",
            fixture_path,
            "--max-depth",
            "1",
            "--json",
        ])
        .assert()
        .code(7)
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(document["data"]["summary"]["total"], 3);

    let output = binary()
        .args([
            "verify",
            "batch",
            "--recursive",
            root.path().to_str().unwrap(),
            "--contract",
            &contract_id,
            "--rpc-fixture",
            fixture_path,
            "--max-depth",
            "0",
            "--json",
        ])
        .assert()
        .code(7)
        .get_output()
        .stdout
        .clone();
    let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(document["data"]["summary"]["total"], 2);
}

#[test]
fn verify_batch_recursive_rejects_invalid_inputs() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let contract_id = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let fixture_file = write_temp(instance_fixture([7u8; 32]).as_bytes(), ".json");
    let fixture_path = fixture_file.path().to_str().unwrap();
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("a.wasm"), &wasm).unwrap();

    let missing = root.path().join("missing");
    binary()
        .args([
            "verify",
            "batch",
            "--recursive",
            missing.to_str().unwrap(),
            "--contract",
            &contract_id,
            "--rpc-fixture",
            fixture_path,
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("cannot read recursive directory"));

    let empty = tempfile::tempdir().unwrap();
    binary()
        .args([
            "verify",
            "batch",
            "--recursive",
            empty.path().to_str().unwrap(),
            "--contract",
            &contract_id,
            "--rpc-fixture",
            fixture_path,
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("no .wasm artifacts found"));

    binary()
        .args([
            "verify",
            "batch",
            "--recursive",
            root.path().to_str().unwrap(),
            "--rpc-fixture",
            fixture_path,
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("--recursive requires --contract"));

    let manifest = write_temp(br#"{"entries":[]}"#, ".json");
    binary()
        .args([
            "verify",
            "batch",
            manifest.path().to_str().unwrap(),
            "--recursive",
            root.path().to_str().unwrap(),
            "--contract",
            &contract_id,
            "--rpc-fixture",
            fixture_path,
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("either a manifest or --recursive"));

    binary()
        .args(["verify", "batch"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains(
            "requires a manifest or --recursive",
        ));
}

#[test]
fn verify_batch_reports_aggregate_status_from_a_manifest() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let wasm_file = write_temp(&wasm, ".wasm");
    let fixture = instance_fixture([7u8; 32]);
    let fixture_file = write_temp(fixture.as_bytes(), ".json");
    let contract_a = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let contract_b = format!("{}", stellar_strkey::Contract([10u8; 32]));
    let wasm_path = wasm_file.path().to_str().unwrap();
    let fixture_path = fixture_file.path().to_str().unwrap();
    let manifest = serde_json::json!({
        "entries": [
            {"artifact": wasm_path, "contract": contract_a, "rpc_fixture": fixture_path},
            {"artifact": wasm_path, "contract": contract_b, "rpc_fixture": fixture_path}
        ]
    });
    let manifest_file = write_temp(manifest.to_string().as_bytes(), ".json");

    binary()
        .args(["verify", "batch", manifest_file.path().to_str().unwrap()])
        .arg("--json")
        .assert()
        .code(7)
        .stdout(predicate::str::contains("\"kind\": \"verify.batch\""))
        .stdout(predicate::str::contains("\"total\": 2"))
        .stdout(predicate::str::contains("\"mismatched\": 2"));
}

#[test]
fn verify_batch_junit_outputs_xml_and_rejects_other_commands() {
    let wasm = module_with_spec(&[spec_function("hello", &[], Some(ScSpecTypeDef::Bool))]);
    let wasm_file = write_temp(&wasm, ".wasm");
    let fixture = instance_fixture([7u8; 32]);
    let fixture_file = write_temp(fixture.as_bytes(), ".json");
    let contract_a = format!("{}", stellar_strkey::Contract([9u8; 32]));
    let contract_b = format!("{}", stellar_strkey::Contract([10u8; 32]));
    let wasm_path = wasm_file.path().to_str().unwrap();
    let fixture_path = fixture_file.path().to_str().unwrap();
    let manifest = serde_json::json!({
        "entries": [
            {"artifact": wasm_path, "contract": contract_a, "rpc_fixture": fixture_path},
            {"artifact": wasm_path, "contract": contract_b, "rpc_fixture": fixture_path}
        ]
    });
    let manifest_file = write_temp(manifest.to_string().as_bytes(), ".json");

    let output = binary()
        .args([
            "verify",
            "batch",
            manifest_file.path().to_str().unwrap(),
            "--format",
            "junit",
        ])
        .assert()
        .code(7)
        .get_output()
        .stdout
        .clone();
    let xml = String::from_utf8(output).unwrap();
    assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
    assert!(xml.contains("<testsuites tests=\"2\" failures=\"2\" errors=\"0\" skipped=\"0\">"));
    assert!(xml.contains("<testsuite name=\"verify.batch\""));
    assert!(xml.contains("<failure message="));
    assert_eq!(xml.matches("<testcase ").count(), 2);

    binary()
        .args(["events", fixture_path, "--format", "junit"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "JUnit output is only available for `verify batch`",
        ));
}

fn filter_fixture() -> Vec<ScSpecEntry> {
    use observatory_testutil::spec::{
        spec_error_enum, spec_event, spec_function, spec_struct, spec_union,
    };
    use stellar_xdr::ScSpecEventParamLocationV0;
    vec![
        spec_function("transfer", &[], None),
        spec_function("transfer_admin", &[], None),
        spec_function("mint", &[], None),
        spec_struct("Recipient", &[]),
        spec_struct("TransferReceipt", &[]),
        spec_union("Payload", &[("None", None)]),
        spec_enum_with_doc("Status", "", &[("Active", "", 0)]),
        spec_error_enum("TransferError", &[("Denied", 1)]),
        spec_event(
            "transfer_done",
            &["transfer"],
            &[(
                "amount",
                ScSpecTypeDef::I128,
                ScSpecEventParamLocationV0::Data,
            )],
        ),
    ]
}

#[test]
fn spec_search_and_kind_filters_apply_to_human_and_json() {
    let file = write_temp(&module_with_spec(&filter_fixture()), ".wasm");
    let path = file.path().to_str().unwrap();

    binary()
        .args(["spec", path, "--search", "TRANSFER"])
        .assert()
        .success()
        .stdout(predicate::str::contains("fn transfer"))
        .stdout(predicate::str::contains("fn transfer_admin"))
        .stdout(predicate::str::contains("struct TransferReceipt"))
        .stdout(predicate::str::contains("error enum TransferError"))
        .stdout(predicate::str::contains("event transfer_done"))
        .stdout(predicate::str::contains("struct Recipient").not())
        .stdout(predicate::str::contains("fn mint").not());

    let output = binary()
        .args([
            "spec", path, "--search", "transfer", "--kind", "function", "--json",
        ])
        .output()
        .expect("run spec json");
    assert!(output.status.success());
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let spec = &document["data"]["spec"];
    let functions: Vec<&str> = spec["functions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["name"].as_str().unwrap())
        .collect();
    assert_eq!(functions, vec!["transfer", "transfer_admin"]);
    assert!(spec["structs"].as_array().unwrap().is_empty());
    assert!(spec["events"].as_array().unwrap().is_empty());
    assert_eq!(document["data"]["summary"]["functions"], 2);
    assert_eq!(document["data"]["summary"]["structs"], 0);

    let output = binary()
        .args(["spec", path, "--kind", "error-enum", "--json"])
        .output()
        .expect("run spec kind");
    assert!(output.status.success());
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let error_enums = document["data"]["spec"]["error_enums"].as_array().unwrap();
    assert_eq!(error_enums.len(), 1);
    assert_eq!(error_enums[0]["name"], "TransferError");
    assert!(document["data"]["spec"]["functions"]
        .as_array()
        .unwrap()
        .is_empty());

    // Empty matches are a successful, empty result.
    let output = binary()
        .args(["spec", path, "--search", "does-not-exist", "--json"])
        .output()
        .expect("run empty spec");
    assert!(output.status.success());
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["data"]["summary"]["functions"], 0);
    assert!(document["data"]["spec"]["functions"]
        .as_array()
        .unwrap()
        .is_empty());
    binary()
        .args(["spec", path, "--search", "does-not-exist"])
        .assert()
        .success()
        .stdout(predicate::str::contains("fn ").not());

    // Composes with --function and --type.
    binary()
        .args([
            "spec",
            path,
            "--function",
            "transfer",
            "--search",
            "TRANSFER",
            "--kind",
            "function",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("function transfer"));
    binary()
        .args([
            "spec",
            path,
            "--type",
            "Recipient",
            "--search",
            "recip",
            "--kind",
            "struct",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("struct Recipient"));

    // Contradictory combinations fail instead of printing something else.
    binary()
        .args(["spec", path, "--function", "transfer", "--search", "mint"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("no function named `transfer`"));
    binary()
        .args(["spec", path, "--function", "transfer", "--kind", "struct"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot be combined"));
    binary()
        .args(["spec", path, "--type", "Recipient", "--kind", "function"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot be combined"));
    binary()
        .args([
            "spec",
            path,
            "--type",
            "Recipient",
            "--function",
            "transfer",
        ])
        .assert()
        .code(2);
}

#[test]
fn spec_rejects_unknown_kind_as_usage_error() {
    let file = write_temp(&module_with_spec(&filter_fixture()), ".wasm");
    binary()
        .args(["spec", file.path().to_str().unwrap(), "--kind", "bogus"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("invalid value"));
}

#[test]
fn diff_allowlist_separates_acknowledged_changes() {
    let old = write_temp(
        &module_with_spec(&[
            spec_function("keep", &[], None),
            spec_function("legacy", &[], None),
        ]),
        ".wasm",
    );
    let new = write_temp(
        &module_with_spec(&[
            spec_function("keep", &[], None),
            spec_function("fresh", &[], None),
        ]),
        ".wasm",
    );
    let allowlist = write_temp(
        br#"{
            "schema_version": "1.0",
            "entries": [
                {"kind": "function_added", "path": "function::*", "reason": "approved addition"}
            ]
        }"#,
        ".json",
    );
    let output = binary()
        .args([
            "diff",
            old.path().to_str().unwrap(),
            new.path().to_str().unwrap(),
            "--allowlist",
            allowlist.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run diff allowlist");
    assert!(output.status.success());
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let data = &document["data"];
    let changes = data["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0]["kind"], "function_removed");
    assert_eq!(changes[0]["path"], "function::legacy");
    assert_eq!(data["summary"]["total"], 1);
    assert_eq!(data["summary"]["breaking"], 1);
    assert_eq!(data["summary"]["non_breaking"], 0);
    assert_eq!(data["summary"]["acknowledged"], 1);
    let acknowledged = data["acknowledged_changes"].as_array().unwrap();
    assert_eq!(acknowledged.len(), 1);
    assert_eq!(acknowledged[0]["kind"], "function_added");
    assert_eq!(acknowledged[0]["path"], "function::fresh");

    binary()
        .args([
            "diff",
            old.path().to_str().unwrap(),
            new.path().to_str().unwrap(),
            "--allowlist",
            allowlist.path().to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("acknowledged: 1"))
        .stdout(predicate::str::contains("function::fresh"))
        .stdout(predicate::str::contains("function::legacy"));
}

#[test]
fn diff_rejects_malformed_or_expired_allowlist_before_wasm_work() {
    let malformed = write_temp(b"{", ".json");
    binary()
        .args([
            "diff",
            "missing-old.wasm",
            "missing-new.wasm",
            "--allowlist",
            malformed.path().to_str().unwrap(),
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("invalid allowlist file"))
        .stderr(predicate::str::contains("missing-old.wasm").not());

    let expired = write_temp(
        br#"{
            "schema_version": "1.0",
            "entries": [
                {"kind": "function_added", "reason": "temporary waiver", "expires": "2000-01-01"}
            ]
        }"#,
        ".json",
    );
    binary()
        .args([
            "diff",
            "missing-old.wasm",
            "missing-new.wasm",
            "--allowlist",
            expired.path().to_str().unwrap(),
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("2000-01-01"))
        .stderr(predicate::str::contains("temporary waiver"))
        .stderr(predicate::str::contains("expired"))
        .stderr(predicate::str::contains("missing-old.wasm").not());

    let unknown = write_temp(
        br#"{"schema_version":"1.0","entries":[{"kind":"function_added","reason":"x","surprise":true}]}"#,
        ".json",
    );
    binary()
        .args([
            "diff",
            "missing-old.wasm",
            "missing-new.wasm",
            "--allowlist",
            unknown.path().to_str().unwrap(),
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("unknown field"));
}

#[test]
fn output_writes_json_sarif_and_human_reports_atomically() {
    let directory = tempfile::tempdir().unwrap();
    let json_path = directory.path().join("doctor.json");
    let human_path = directory.path().join("doctor.txt");
    let sarif_path = directory.path().join("inspect.sarif");

    let expected_json = binary().args(["doctor", "--json"]).output().unwrap();
    assert!(expected_json.status.success());
    let output = binary()
        .args([
            "doctor",
            "--json",
            "--output",
            json_path.to_str().unwrap(),
            "--verbose",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(output.stdout.is_empty(), "stdout must stay empty");
    assert!(String::from_utf8_lossy(&output.stderr).contains("running `doctor`"));
    assert_eq!(std::fs::read(&json_path).unwrap(), expected_json.stdout);
    let document: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&json_path).unwrap()).unwrap();
    assert_eq!(document["kind"], "doctor");

    let expected_human = binary().args(["doctor"]).output().unwrap();
    assert!(expected_human.status.success());
    let output = binary()
        .args(["doctor", "--output", human_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(output.stdout.is_empty(), "stdout must stay empty");
    assert_eq!(std::fs::read(&human_path).unwrap(), expected_human.stdout);

    let wasm = write_temp(&minimal_module(), ".wasm");
    let wasm_path = wasm.path().to_str().unwrap().to_string();
    let expected_sarif = binary()
        .args(["inspect", &wasm_path, "--security", "--format", "sarif"])
        .output()
        .unwrap();
    assert!(expected_sarif.status.success());
    let output = binary()
        .args([
            "inspect",
            &wasm_path,
            "--security",
            "--format",
            "sarif",
            "--output",
            sarif_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(output.stdout.is_empty(), "stdout must stay empty");
    let sarif = std::fs::read_to_string(&sarif_path).unwrap();
    assert_eq!(sarif.as_bytes(), expected_sarif.stdout.as_slice());
    let sarif_document: serde_json::Value = serde_json::from_str(&sarif).unwrap();
    assert_eq!(sarif_document["version"], "2.1.0");

    let leftovers = std::fs::read_dir(directory.path())
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-"))
        .count();
    assert_eq!(leftovers, 0, "temporary files must be cleaned up");
}

#[test]
fn output_keeps_existing_target_on_failure_and_leaves_stdout_empty() {
    let directory = tempfile::tempdir().unwrap();
    let target = directory.path().join("report.json");
    std::fs::write(&target, b"existing report").unwrap();

    let output = binary()
        .args([
            "inspect",
            "definitely-missing.wasm",
            "--json",
            "--output",
            target.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty(), "stdout must stay empty");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("\"kind\":\"error\""), "{stderr}");
    assert_eq!(std::fs::read(&target).unwrap(), b"existing report");

    let leftovers = std::fs::read_dir(directory.path())
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-"))
        .count();
    assert_eq!(leftovers, 0, "temporary files must be cleaned up");
}

#[test]
fn output_rejects_directories() {
    let directory = tempfile::tempdir().unwrap();
    let output = binary()
        .args([
            "doctor",
            "--json",
            "--output",
            directory.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("is a directory"), "{stderr}");
    assert!(directory.path().is_dir());

    let missing_parent = directory.path().join("missing").join("report.json");
    let output = binary()
        .args([
            "doctor",
            "--json",
            "--output",
            missing_parent.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    assert!(!missing_parent.exists());
}
