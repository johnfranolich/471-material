use collect_agent_artifacts::json::JsonValue;
use collect_agent_artifacts::{
    aggregate_numbat_records, build_correlation_summary, collect_numbat_records, extract_strings,
    load_sightings_data, map_artifacts_to_sightings, parse_jsonl, render_html_report, run_cmd,
    run_yara,
};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

fn usage() {
    eprintln!(
        "Usage: collect_agent_artifacts --memory <PATH> --mcprecon <PATH> [OPTIONS]\n\n\
         Options:\n  \
           --memory <PATH>          Path to .vmem/.raw image (required)\n  \
           --mcprecon <PATH>        Path to mcprecon.py (required)\n  \
           --agent <NAME>           Optional agent filter for live `numbat scan`\n  \
           --numbat-input <PATH>    Existing Numbat NDJSON file or directory (repeatable)\n  \
           --yara-rules <PATH>      Path to YARA rules file\n  \
           --sightings-json <PATH>  Path to AI Offensive Tool Sightings JSON snapshot\n  \
           --output <PATH>          Output JSON bundle path (default: agent_forensics_bundle.json)\n  \
           --html-report <PATH>     Optional path to write a self-contained HTML report\n  \
           --max-strings <N>        Maximum keyword-filtered strings (default: 200)\n  \
           -h, --help               Show this help message"
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut memory: Option<PathBuf> = None;
    let mut mcprecon: Option<PathBuf> = None;
    let mut agent: Option<String> = None;
    let mut numbat_inputs: Vec<PathBuf> = Vec::new();
    let mut yara_rules: Option<PathBuf> = None;
    let mut sightings_json: Option<PathBuf> = None;
    let mut output = PathBuf::from("agent_forensics_bundle.json");
    let mut html_report: Option<PathBuf> = None;
    let mut max_strings: usize = 200;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                usage();
                process::exit(0);
            }
            "--memory" => {
                i += 1;
                memory = args.get(i).map(PathBuf::from);
            }
            "--mcprecon" => {
                i += 1;
                mcprecon = args.get(i).map(PathBuf::from);
            }
            "--agent" => {
                i += 1;
                agent = args.get(i).cloned();
            }
            "--numbat-input" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    numbat_inputs.push(PathBuf::from(p));
                }
            }
            "--yara-rules" => {
                i += 1;
                yara_rules = args.get(i).map(PathBuf::from);
            }
            "--sightings-json" => {
                i += 1;
                sightings_json = args.get(i).map(PathBuf::from);
            }
            "--output" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    output = PathBuf::from(p);
                }
            }
            "--html-report" => {
                i += 1;
                html_report = args.get(i).map(PathBuf::from);
            }
            "--max-strings" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    max_strings = v.parse().unwrap_or(200);
                }
            }
            other => {
                eprintln!("Unknown argument: {}", other);
                usage();
                process::exit(2);
            }
        }
        i += 1;
    }

    let Some(mem_path) = memory else {
        eprintln!("Error: --memory is required");
        usage();
        process::exit(2);
    };
    let Some(mcprecon_path) = mcprecon else {
        eprintln!("Error: --mcprecon is required");
        usage();
        process::exit(2);
    };

    // Resolve default relative YARA and sightings paths if omitted
    let default_yara = PathBuf::from("../rules/agent_runtime_artifacts.yar");
    if yara_rules.is_none() && default_yara.is_file() {
        yara_rules = Some(default_yara);
    }
    let default_sightings = PathBuf::from("../data/ai_offensive_tool_sightings.json");
    if sightings_json.is_none() && default_sightings.is_file() {
        sightings_json = Some(default_sightings);
    }

    let numbat_records = collect_numbat_records(&numbat_inputs, agent.as_deref(), true);
    let numbat_summary = aggregate_numbat_records(&numbat_records);

    let mcprecon_args = vec![
        mcprecon_path.to_string_lossy().into_owned(),
        mem_path.to_string_lossy().into_owned(),
        "--mcp-only".to_string(),
        "--emit-raw".to_string(),
    ];
    let mcprecon_records = parse_jsonl(&run_cmd("python3", &mcprecon_args));
    let yara_matches = run_yara(yara_rules.as_deref(), &mem_path);
    let string_hits = extract_strings(&mem_path, max_strings);
    let correlation = build_correlation_summary(&numbat_summary, &mcprecon_records, &string_hits);

    let sightings_data = load_sightings_data(sightings_json.as_deref());
    let threat_intel_mapping = map_artifacts_to_sightings(
        &numbat_summary,
        &mcprecon_records,
        &yara_matches,
        &string_hits,
        &correlation,
        &sightings_data,
    );

    let mut sources = BTreeMap::new();
    sources.insert("numbat_records".into(), JsonValue::Array(numbat_records));
    sources.insert("mcprecon_records".into(), JsonValue::Array(mcprecon_records));
    sources.insert("yara_matches".into(), JsonValue::Array(yara_matches));
    sources.insert(
        "memory_string_hits".into(),
        JsonValue::Array(string_hits.into_iter().map(JsonValue::String).collect()),
    );

    let mut bundle_map = BTreeMap::new();
    bundle_map.insert("schema".into(), JsonValue::String("agent-forensics-bundle-v1".into()));
    bundle_map.insert("numbat_summary".into(), numbat_summary);
    bundle_map.insert("correlation_summary".into(), correlation);
    bundle_map.insert("threat_intel_mapping".into(), threat_intel_mapping);
    bundle_map.insert("sources".into(), JsonValue::Object(sources));
    bundle_map.insert(
        "llm_prompt_hint".into(),
        JsonValue::String(
            "Review numbat_summary, correlation_summary, and threat_intel_mapping. \
             Compare disk logs against volatile memory artifacts and verify why each \
             candidate threat actor received its stated confidence level."
                .into(),
        ),
    );
    let bundle = JsonValue::Object(bundle_map);

    if let Err(err) = fs::write(&output, bundle.to_json_pretty()) {
        eprintln!("Failed to write {}: {}", output.display(), err);
        process::exit(1);
    }
    println!("Wrote {}", output.display());

    if let Some(html_path) = html_report {
        if let Err(err) = fs::write(&html_path, render_html_report(&bundle)) {
            eprintln!("Failed to write {}: {}", html_path.display(), err);
            process::exit(1);
        }
        println!("Wrote {}", html_path.display());
    }
}
