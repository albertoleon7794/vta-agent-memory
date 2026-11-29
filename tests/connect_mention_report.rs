//! The agent's report to its owner about other people's mentions, held to keyring-wallet's shared
//! `mention-report.json` (merged into `feat/agent-connect` by #1176): every valid payload reads as its stated report
//! and is what `build` sends for it, every refusal is refused for its stated reason in the stated order, and names are
//! trimmed as JavaScript trims them.

use std::path::Path;

use serde_json::{Map, Value, json};
use vta_agent_memory::connect::others::report::{
    MENTION_REPORT, Report, ReportProblem, build, check_payload, is_js_white_space, js_trim,
};

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/agent-connect/mention-report.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn obj(v: &Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

fn problem(code: &str) -> ReportProblem {
    [
        ReportProblem::Missing,
        ReportProblem::ExtraMember,
        ReportProblem::Member,
        ReportProblem::Room,
        ReportProblem::Count,
        ReportProblem::Replied,
    ]
    .into_iter()
    .find(|p| p.code() == code)
    .unwrap_or_else(|| panic!("no problem named {code:?}"))
}

#[test]
fn the_vectors_type_is_the_one_the_agent_sends() {
    assert_eq!(vectors()["type"], MENTION_REPORT);
}

#[test]
fn every_valid_payload_reads_as_its_report_and_is_what_build_sends() {
    let v = vectors();
    let valid = v["valid"].as_array().unwrap();
    assert!(!valid.is_empty());
    for case in valid {
        let r = &case["report"];
        let want = Report {
            member: r["member"].as_str().unwrap().into(),
            room: r["room"].as_str().unwrap().into(),
            count: r["count"].as_u64().unwrap(),
            replied: r["replied"].as_bool().unwrap(),
        };
        assert_eq!(
            check_payload(&obj(&case["payload"])),
            Ok(want.clone()),
            "{}",
            case["name"]
        );
        // What the agent sends for that report is a 1.0 payload Keyring reads back as the same report.
        let sent = build(&want.member, &want.room, want.count, want.replied).unwrap();
        assert_eq!(sent["version"], "1.0", "{}", case["name"]);
        assert_eq!(check_payload(&sent), Ok(want), "{}", case["name"]);
    }
}

#[test]
fn every_refusal_is_refused_for_its_stated_reason() {
    let v = vectors();
    let refuse = v["refuse"].as_array().unwrap();
    assert!(!refuse.is_empty());
    for case in refuse {
        assert_eq!(
            check_payload(&obj(&case["payload"])),
            Err(problem(case["reason"].as_str().unwrap())),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn names_are_trimmed_as_javascript_trims_them() {
    // U+FEFF is JavaScript white space and not Rust's: build trims it, as Keyring's parser would.
    assert!(is_js_white_space('\u{FEFF}'));
    assert!(!'\u{FEFF}'.is_whitespace());
    let sent = build("\u{FEFF}Dana Reyes\u{FEFF}", "Book club", 1, true).unwrap();
    assert_eq!(sent["member"], "Dana Reyes");
    // Control: Rust's trim leaves U+FEFF, which Keyring refuses as white space at an end.
    let rust_trimmed = json!({ "version": "1.0", "member": "\u{FEFF}Dana Reyes".trim(), "room": "Book club",
                               "count": 1, "replied": true });
    assert_eq!(
        check_payload(&obj(&rust_trimmed)),
        Err(ReportProblem::Member)
    );
    // U+0085 is Rust white space and not JavaScript's, and a name may not hold it anywhere: never trimmed away.
    assert!('\u{0085}'.is_whitespace());
    assert!(!is_js_white_space('\u{0085}'));
    assert_eq!(js_trim("\u{0085}Dana"), "\u{0085}Dana");
    assert_eq!(
        build("\u{0085}Dana", "Book club", 1, true),
        Err(ReportProblem::Member)
    );
    // The rest of ECMAScript's set: a no-break space, the Zs spaces, the line terminators.
    for ws in [
        '\u{00A0}', '\u{1680}', '\u{2000}', '\u{200A}', '\u{202F}', '\u{205F}', '\u{3000}', '\n',
        '\r',
    ] {
        assert_eq!(
            js_trim(&format!("{ws}Dana{ws}")),
            "Dana",
            "U+{:04X}",
            ws as u32
        );
    }
    // A zero-width space is not white space in either language, and stays.
    assert_eq!(js_trim("\u{200B}Dana"), "\u{200B}Dana");
}

#[test]
fn build_refuses_what_keyring_would_refuse_rather_than_send_it() {
    assert_eq!(
        build("   ", "Book club", 1, true),
        Err(ReportProblem::Member)
    );
    assert_eq!(
        build("Dana", "Book\nclub", 1, true),
        Err(ReportProblem::Room)
    );
    assert_eq!(
        build("Dana", "Book club", 0, true),
        Err(ReportProblem::Count)
    );
    assert_eq!(
        build("Dana", "Book club", 9_007_199_254_740_992, true),
        Err(ReportProblem::Count)
    );
    let long: String = "M".repeat(201);
    assert_eq!(
        build(&long, "Book club", 1, true),
        Err(ReportProblem::Member)
    );
    // Control: the same report with a good name goes.
    assert!(build("Dana", "Book club", 1, true).is_ok());
}
