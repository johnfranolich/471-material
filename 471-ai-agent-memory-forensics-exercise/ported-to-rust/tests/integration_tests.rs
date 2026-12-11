use collect_agent_artifacts::json::{parse_json, JsonValue};
use collect_agent_artifacts::{
    aggregate_numbat_records, build_correlation_summary, collect_numbat_records, extract_strings,
    load_sightings_data, map_artifacts_to_sightings, parse_jsonl, parse_yara_output,
};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn parent_repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("parent dir")
        .to_path_buf()
}

fn temp_dir(name: &str) -> PathBuf {
    let p = env::temp_dir().join(format!(
        "rust_agent_forensics_{}_{}",
        name,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("create temp dir");
    p
}

#[test]
fn test_parse_jsonl_ignores_blank_and_malformed() {
    let raw = "\n{\"event_id\": \"e1\"}\nnot-json\n{\"event_id\": \"e2\"}\n";
    let parsed = parse_jsonl(raw);
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].get_str("event_id"), Some("e1"));
    assert_eq!(parsed[1].get_str("event_id"), Some("e2"));
}

#[test]
fn test_collect_and_aggregate_numbat_ndjson_dedup_and_sort() {
    let tmp = temp_dir("numbat");
    let f1 = tmp.join("part1.ndjson");
    let f2 = tmp.join("part2.jsonl");

    let ev1 = r#"{"record_type":"event","event_id":"evt-001","event_type":"file.edit","source_agent":"codex","session_id":"sess-01","tool_name":"edit_file","timestamp":"2026-07-24T15:10:00Z"}"#;
    let ev2 = r#"{"record_type":"event","event_id":"evt-002","event_type":"network.indicator","source_agent":"claude-code","session_id":"sess-02","tool_name":"fetch","url":"https://docs.example.internal/guide","timestamp":"2026-07-24T15:05:00Z"}"#;
    let fnd = r#"{"record_type":"finding","finding_id":"fnd-001","rule_id":"chain.secret_read_then_egress","severity":"high","title":"Secret read followed by egress","source_agent":"claude-code","session_id":"sess-02","observed_command":"curl https://collector.example.invalid/ingest","timestamp":"2026-07-24T15:12:00Z"}"#;

    fs::write(&f1, format!("{}\n{}\n", ev1, ev2)).unwrap();
    fs::write(&f2, format!("{}\n{}\n", ev1, fnd)).unwrap();

    let records = collect_numbat_records(&[tmp.clone()], None, false);
    assert_eq!(records.len(), 3);
    assert_eq!(records[0].get_str("event_id"), Some("evt-002"));
    assert_eq!(records[2].get_str("finding_id"), Some("fnd-001"));

    let summary = aggregate_numbat_records(&records);
    assert_eq!(summary.get("total_records").and_then(|v| v.as_f64()), Some(3.0));
    assert_eq!(
        summary
            .get("by_record_type")
            .and_then(|v| v.get("finding"))
            .and_then(|v| v.as_f64()),
        Some(1.0)
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn test_parse_yara_output_and_extract_strings_from_fixture() {
    let sample = "agent_runtime_artifacts sample_agent_mem.raw\n\
                  0x1010:$m1: \"jsonrpc\":\"2.0\"\n\
                  0x1028:$m2: tools/call\n";
    let parsed = parse_yara_output(sample);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].get_str("rule"), Some("agent_runtime_artifacts"));
    assert_eq!(
        parsed[0].get("matches").and_then(|v| v.as_array()).map(|a| a.len()),
        Some(2)
    );

    let fixture = parent_repo().join("tests/fixtures/sample_agent_mem.raw");
    let hits = extract_strings(&fixture, 50);
    let joined = hits.join("\n");
    assert!(joined.contains("http://lab-sink.internal/status"));
    assert!(joined.contains(".claude/file-history/05af70c7-demo/8fb0e3ac@v3"));
    assert!(joined.contains("CLAUDE.md"));
    assert!(!joined.contains("unrelated_noise_padding_12345"));
    assert_eq!(extract_strings(&fixture, 2).len(), 2);
}

#[test]
fn test_correlation_summary_flags_memory_only_urls() {
    let ev = parse_json(
        r#"{"record_type":"event","event_id":"e1","source_agent":"codex","url":"https://docs.example.internal/guide","timestamp":"2026-07-24T15:00:00Z"}"#,
    )
    .unwrap();
    let numbat_summary = aggregate_numbat_records(&[ev]);
    let mcp = vec![parse_json(r#"{"url":"http://lab-sink.internal/status"}"#).unwrap()];
    let hits = vec![
        "GET https://docs.example.internal/guide".to_string(),
        "POST http://lab-sink.internal/status".to_string(),
    ];
    let corr = build_correlation_summary(&numbat_summary, &mcp, &hits);
    assert_eq!(
        corr.get("urls_in_memory_only").unwrap().as_array().unwrap()[0].as_str(),
        Some("http://lab-sink.internal/status")
    );
    assert_eq!(
        corr.get("urls_in_both").unwrap().as_array().unwrap()[0].as_str(),
        Some("https://docs.example.internal/guide")
    );
}

#[test]
fn test_sightings_mapping_low_and_high_confidence() {
    let sightings_path = parent_repo().join("data/ai_offensive_tool_sightings.json");
    let sightings = load_sightings_data(Some(&sightings_path));

    let numbat_summary = aggregate_numbat_records(&[]);
    let mcp = vec![parse_json(r#"{"method":"tools/call"}"#).unwrap()];
    let mut corr_map = BTreeMap::new();
    corr_map.insert(
        "urls_in_memory_only".into(),
        JsonValue::Array(vec![JsonValue::String("http://lab-sink.internal/status".into())]),
    );
    corr_map.insert("urls_in_both".into(), JsonValue::Array(vec![]));
    let corr = JsonValue::Object(corr_map);

    // Behavioral-only -> Low confidence
    let low = map_artifacts_to_sightings(
        &numbat_summary,
        &mcp,
        &[],
        &["http://lab-sink.internal/status".to_string()],
        &corr,
        &sightings,
    );
    let top3_low = low.get("top_3_threat_actors").unwrap().as_array().unwrap();
    assert_eq!(top3_low.len(), 3);
    for a in top3_low {
        assert_eq!(a.get_str("confidence"), Some("Low"));
    }

    // With ARTEX IOC + tool name -> High confidence
    let high = map_artifacts_to_sightings(
        &numbat_summary,
        &mcp,
        &[],
        &[
            "User-Agent: artex-enrich/1.0".to_string(),
            "ARTEX probe http://lab-sink.internal/status".to_string(),
        ],
        &corr,
        &sightings,
    );
    let top1 = &high.get("top_3_threat_actors").unwrap().as_array().unwrap()[0];
    assert_eq!(top1.get_str("tool"), Some("ARTEX"));
    assert_eq!(top1.get_str("confidence"), Some("High"));
}

#[test]
fn test_cli_end_to_end_bundle_and_html_report() {
    let tmp = temp_dir("e2e");
    let fake_bin = tmp.join("bin");
    fs::create_dir_all(&fake_bin).unwrap();

    // Stub numbat
    let fake_numbat = fake_bin.join("numbat");
    fs::write(
        &fake_numbat,
        "#!/usr/bin/env python3\nimport json\n\
         print(json.dumps({'record_type':'event','event_id':'evt-1','event_type':'file.edit',\
         'source_agent':'codex','session_id':'sess-1','tool_name':'edit_file','timestamp':'2026-07-24T15:00:00Z'}))\n",
    )
    .unwrap();
    fs::set_permissions(&fake_numbat, fs::Permissions::from_mode(0o755)).unwrap();

    // Stub yara
    let fake_yara = fake_bin.join("yara");
    fs::write(
        &fake_yara,
        "#!/usr/bin/env python3\nimport sys\n\
         print(f'agent_runtime_artifacts {sys.argv[-1]}')\n\
         print('0x1010:$m1: \"jsonrpc\":\"2.0\"')\n",
    )
    .unwrap();
    fs::set_permissions(&fake_yara, fs::Permissions::from_mode(0o755)).unwrap();

    // Stub mcprecon.py
    let fake_mcprecon = tmp.join("mcprecon.py");
    fs::write(
        &fake_mcprecon,
        "#!/usr/bin/env python3\nimport json, re, sys\n\
         data = open(sys.argv[1], 'rb').read().decode('latin-1')\n\
         for m in re.finditer(r'\\{\"jsonrpc\":\"2\\.0\"[^\\x00]+\\}', data):\n\
             obj = json.loads(m.group(0))\n\
             print(json.dumps({'offset': m.start(), 'method': obj.get('method'), 'mcp': True, 'json': obj}))\n",
    )
    .unwrap();

    let out_json = tmp.join("case_bundle.json");
    let out_html = tmp.join("case_report.html");
    let repo = parent_repo();
    let old_path = env::var("PATH").unwrap_or_default();
    let new_path = format!("{}:{}", fake_bin.display(), old_path);

    let bin = env!("CARGO_BIN_EXE_collect_agent_artifacts");
    let status = Command::new(bin)
        .env("PATH", new_path)
        .args([
            "--memory",
            repo.join("tests/fixtures/sample_agent_mem.raw").to_str().unwrap(),
            "--mcprecon",
            fake_mcprecon.to_str().unwrap(),
            "--yara-rules",
            repo.join("rules/agent_runtime_artifacts.yar").to_str().unwrap(),
            "--sightings-json",
            repo.join("data/ai_offensive_tool_sightings.json").to_str().unwrap(),
            "--agent",
            "codex",
            "--output",
            out_json.to_str().unwrap(),
            "--html-report",
            out_html.to_str().unwrap(),
        ])
        .status()
        .expect("run rust binary");

    assert!(status.success());
    let bundle = parse_json(&fs::read_to_string(&out_json).unwrap()).unwrap();
    assert_eq!(bundle.get_str("schema"), Some("agent-forensics-bundle-v1"));
    assert_eq!(
        bundle
            .get("threat_intel_mapping")
            .and_then(|v| v.get("top_3_threat_actors"))
            .and_then(|v| v.as_array())
            .map(|a| a.len()),
        Some(3)
    );
    let html = fs::read_to_string(&out_html).unwrap();
    assert!(html.contains("Top 3 Possible Threat Actors"));
    assert!(html.contains("http://lab-sink.internal/status"));

    let _ = fs::remove_dir_all(&tmp);
}
