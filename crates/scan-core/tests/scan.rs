//! Indicator and hostile-input tests over synthetic modules (see common/).

mod common;

use common::{leb, module, name, section};
use scan_core::limits::{
    MAX_CUSTOM_SECTIONS, MAX_ENV_META_BYTES, MAX_ENV_META_SECTIONS, MAX_MODULE_BYTES,
    MAX_SPEC_BYTES, MAX_SPEC_SECTIONS,
};
use scan_core::parse::{Module, parse};
use scan_core::report::NOT_CHECKED;
use scan_core::{KnownBadHashes, RULESET_VERSION, ScanError, scan};

fn codes(bytes: &[u8]) -> Vec<&'static str> {
    scan(bytes, &KnownBadHashes::default())
        .unwrap()
        .indicators
        .iter()
        .map(|i| i.code)
        .collect()
}

const SPEC: (&str, &[u8]) = ("contractspecv0", b"");

#[test]
fn minimal_contract_reports_only_what_was_not_checked() {
    let r = scan(
        &module(&[], &["hello"], &[SPEC]),
        &KnownBadHashes::default(),
    )
    .unwrap();
    assert!(r.indicators.is_empty());
    assert!(r.claimed_meta.spec_present);
    assert_eq!(r.ruleset_version, RULESET_VERSION);
    assert!(!r.not_checked.is_empty());
    assert_eq!(r.wasm_sha256.len(), 64);
}

#[test]
fn missing_spec_section() {
    let bytes = module(&[], &["hello"], &[]);
    assert_eq!(codes(&bytes), ["S-NO-SPEC"]);
    assert!(
        !scan(&bytes, &KnownBadHashes::default())
            .unwrap()
            .claimed_meta
            .spec_present
    );
}

#[test]
fn upgradeable() {
    assert_eq!(
        codes(&module(&[("l", "6")], &["f"], &[SPEC])),
        ["S-UPGRADEABLE"]
    );
}

#[test]
fn creates_contracts_either_host_function() {
    assert_eq!(
        codes(&module(&[("l", "3")], &[], &[SPEC])),
        ["S-CREATES-CONTRACTS"]
    );
    assert_eq!(
        codes(&module(&[("l", "e")], &[], &[SPEC])),
        ["S-CREATES-CONTRACTS"]
    );
}

#[test]
fn cross_call_either_host_function() {
    assert_eq!(
        codes(&module(&[("d", "_")], &[], &[SPEC])),
        ["S-CROSS-CALL"]
    );
    assert_eq!(
        codes(&module(&[("d", "0")], &[], &[SPEC])),
        ["S-CROSS-CALL"]
    );
}

#[test]
fn lookalike_imports_do_not_match() {
    // Same function code in a different module, and the module code with another name.
    assert!(codes(&module(&[("x", "6"), ("l", "7"), ("d", "1")], &[], &[SPEC])).is_empty());
}

#[test]
fn indicators_are_sorted_and_informational() {
    let r = scan(
        &module(&[("d", "_"), ("l", "6"), ("l", "3")], &[], &[]),
        &KnownBadHashes::default(),
    )
    .unwrap();
    let got: Vec<_> = r.indicators.iter().map(|i| i.code).collect();
    assert_eq!(
        got,
        [
            "S-CREATES-CONTRACTS",
            "S-CROSS-CALL",
            "S-NO-SPEC",
            "S-UPGRADEABLE"
        ]
    );
    assert!(r.indicators.iter().all(|i| i.informational));
}

#[test]
fn known_bad_hash_is_not_informational() {
    let bytes = module(&[], &[], &[SPEC]);
    let sha = scan(&bytes, &KnownBadHashes::default())
        .unwrap()
        .wasm_sha256;
    let list = KnownBadHashes::parse(&format!("\n{sha}\n")).unwrap();
    let r = scan(&bytes, &list).unwrap();
    assert_eq!(r.indicators.len(), 1);
    assert_eq!(r.indicators[0].code, "S-KNOWN-BAD-HASH");
    assert!(!r.indicators[0].informational);
}

#[test]
fn hash_list_rejects_malformed_lines() {
    for bad in ["xyz", &"A".repeat(64), &"a".repeat(63), &"a".repeat(65)] {
        assert_eq!(
            KnownBadHashes::parse(bad).unwrap_err(),
            ScanError::BadHashList,
            "{bad}"
        );
    }
}

#[test]
fn spec_section_is_a_claim_not_inspected() {
    // Garbage inside contractspecv0 is still just "present".
    let r = scan(
        &module(&[], &[], &[("contractspecv0", &[0xff; 64])]),
        &KnownBadHashes::default(),
    )
    .unwrap();
    assert!(r.claimed_meta.spec_present);
}

// ---- S-OLD-SDK: the contractenvmetav0 claim ----

const ENVMETA: &str = "contractenvmetav0";

fn env_meta(kind: u32, protocol: u32, pre_release: u32) -> Vec<u8> {
    [kind, protocol, pre_release]
        .iter()
        .flat_map(|v| v.to_be_bytes())
        .collect()
}

/// A module with a spec section and the given extra sections, scanned.
fn claim_of(customs: &[(&str, &[u8])]) -> scan_core::ScanReport {
    let mut sections: Vec<(&str, &[u8])> = vec![SPEC];
    sections.extend_from_slice(customs);
    scan(&module(&[], &["f"], &sections), &KnownBadHashes::default()).unwrap()
}

#[test]
fn a_current_claim_is_recorded_and_raises_nothing() {
    // 23 and 29 are both claims real testnet modules make today.
    for protocol in [23, 29] {
        let body = env_meta(0, protocol, 0);
        let r = claim_of(&[(ENVMETA, body.as_slice())]);
        assert_eq!(r.claimed_meta.protocol_version, Some(protocol));
        assert!(r.indicators.is_empty(), "{protocol}");
    }
}

#[test]
fn an_old_claim_is_informational_and_carries_the_number() {
    let body = env_meta(0, 20, 0);
    let r = claim_of(&[(ENVMETA, body.as_slice())]);
    assert_eq!(r.indicators.len(), 1);
    let i = &r.indicators[0];
    assert_eq!(i.code, "S-OLD-SDK");
    assert!(i.informational, "must never raise a level alone");
    assert_eq!(i.facts["claimed_protocol_version"], "20");

    // The floor itself is not old; one below it is.
    let at_floor = env_meta(0, scan_core::detectors::OLD_PROTOCOL_FLOOR, 0);
    assert_eq!(
        claim_of(&[(ENVMETA, at_floor.as_slice())]).indicators.len(),
        0
    );

    let pre_release = env_meta(0, 19, 3);
    let r = claim_of(&[(ENVMETA, pre_release.as_slice())]);
    assert_eq!(r.indicators[0].facts["claimed_pre_release"], "3");
    assert_eq!(r.claimed_meta.protocol_version, Some(19));
}

#[test]
fn an_unreadable_claim_is_absent_not_a_guess() {
    let truncated = env_meta(0, 23, 0);
    let wrong_arm = env_meta(1, 23, 0);
    let other = env_meta(0, 12, 0);
    let good = env_meta(0, 23, 0);
    let oversized = [0u8; 4096];
    let cases: Vec<Vec<(&str, &[u8])>> = vec![
        vec![],                                       // no section at all
        vec![(ENVMETA, &truncated.as_slice()[..11])], // cut short
        vec![(ENVMETA, wrong_arm.as_slice())],        // unknown union arm
        vec![(ENVMETA, &oversized)],                  // hostile blob
        // Two sections claiming different protocols.
        vec![(ENVMETA, good.as_slice()), (ENVMETA, other.as_slice())],
    ];
    for customs in cases {
        let r = claim_of(&customs);
        assert_eq!(r.claimed_meta.protocol_version, None, "{customs:?}");
        assert!(
            !r.indicators.iter().any(|i| i.code == "S-OLD-SDK"),
            "{customs:?}"
        );
    }
}

#[test]
fn no_claim_omits_the_field_rather_than_emitting_null() {
    let json = serde_json::to_string(&claim_of(&[])).unwrap();
    assert!(!json.contains("protocol_version"), "{json}");
    assert!(json.contains("\"claimed_meta\":{\"spec_present\":true}"));
}

#[test]
fn deterministic_json() {
    let bytes = module(&[("l", "6"), ("d", "0")], &["a", "b"], &[]);
    let a = serde_json::to_string(&scan(&bytes, &KnownBadHashes::default()).unwrap()).unwrap();
    let b = serde_json::to_string(&scan(&bytes, &KnownBadHashes::default()).unwrap()).unwrap();
    assert_eq!(a, b);
}

// ---- hostile input ----

#[test]
fn rejects_oversized_module_before_parsing() {
    let mut bytes = module(&[], &[], &[]);
    bytes.resize(MAX_MODULE_BYTES + 1, 0);
    assert_eq!(
        scan(&bytes, &KnownBadHashes::default()),
        Err(ScanError::TooLarge)
    );
}

#[test]
fn rejects_garbage_and_truncation() {
    let valid = module(&[("l", "6")], &["f"], &[SPEC]);
    let cases: Vec<Vec<u8>> = vec![
        vec![],
        b"not wasm at all".to_vec(),
        b"\0asm\x02\0\0\0".to_vec(),
        valid[..valid.len() / 2].to_vec(),
    ];
    for bytes in cases {
        assert!(
            scan(&bytes, &KnownBadHashes::default()).is_err(),
            "{bytes:?}"
        );
    }
}

#[test]
fn rejects_invalid_function_reference() {
    // Export points at function index 5, which does not exist.
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    section(7, vec![1, 1, b'f', 0x00, 5], &mut m);
    assert_eq!(
        scan(&m, &KnownBadHashes::default()),
        Err(ScanError::Invalid)
    );
}

#[test]
fn caps_custom_section_count() {
    let many: Vec<(&str, &[u8])> = (0..=MAX_CUSTOM_SECTIONS).map(|_| ("x", &b""[..])).collect();
    assert_eq!(
        scan(&module(&[], &[], &many), &KnownBadHashes::default()),
        Err(ScanError::LimitExceeded("custom_sections"))
    );
}

#[test]
fn caps_name_length() {
    let long = "a".repeat(300);
    assert_eq!(
        scan(
            &module(&[(&long, "6")], &[], &[]),
            &KnownBadHashes::default()
        ),
        Err(ScanError::LimitExceeded("name_length"))
    );
}

#[test]
fn never_panics_on_byte_mutations() {
    let valid = module(&[("l", "6"), ("d", "_")], &["f", "g"], &[SPEC]);
    let mut ok = 0;
    for i in 0..valid.len() {
        for flip in [0x01u8, 0x80, 0xff] {
            let mut m = valid.clone();
            m[i] ^= flip;
            if scan(&m, &KnownBadHashes::default()).is_ok() {
                ok += 1;
            }
        }
    }
    assert!(ok > 0);
}

// ---- #89 memories and tables beyond Soroban's one memory ----

/// One memory or table declaration: a minimum and an optional maximum.
type Limits = (u32, Option<u32>);

/// A module declaring `memories` memories and `tables` tables. Each limit
/// carries the flag byte its own encoding needs, so a rejection is about the
/// shape.
fn storage(memories: &[Limits], tables: &[Limits]) -> Vec<u8> {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    section(1, vec![1, 0x60, 0, 0], &mut m);
    section(3, vec![1, 0], &mut m);
    if !tables.is_empty() {
        let mut b = Vec::new();
        leb(tables.len() as u32, &mut b);
        for (min, max) in tables {
            b.push(0x70); // funcref
            b.push(u8::from(max.is_some()));
            leb(*min, &mut b);
            if let Some(limit) = max {
                leb(*limit, &mut b);
            }
        }
        section(4, b, &mut m);
    }
    if !memories.is_empty() {
        let mut b = Vec::new();
        leb(memories.len() as u32, &mut b);
        for (min, max) in memories {
            b.push(u8::from(max.is_some()));
            leb(*min, &mut b);
            if let Some(limit) = max {
                leb(*limit, &mut b);
            }
        }
        section(5, b, &mut m);
    }
    section(10, vec![1, 3, 0, 0x01, 0x0b], &mut m);
    m
}

/// Bytes held for the detectors after the caps in `limits` are applied. This is
/// the amount a hostile module can make the scanner buffer, whatever it declares.
fn retained(module: &Module) -> usize {
    module.spec_bodies.iter().map(Vec::len).sum::<usize>()
        + module.env_meta_bodies.iter().map(Vec::len).sum::<usize>()
}

#[test]
fn test_multi_memory_and_table_wasm() {
    // The single-memory case is what a Soroban contract looks like, and it is
    // the reference for what any other storage shape is allowed to report.
    let base = scan(
        &storage(&[(1, None)], &[(1, None)]),
        &KnownBadHashes::default(),
    )
    .unwrap();
    assert_eq!(base.indicators.len(), 1, "only the missing spec claim");

    // Multiple memories and tables are accepted as-is: nothing about them is a
    // signal, so they must not add or suppress an indicator.
    let shapes: Vec<(&str, Vec<Limits>, Vec<Limits>)> = vec![
        (
            "two of each",
            vec![(1, None), (1, None)],
            vec![(1, None), (1, None)],
        ),
        (
            "shared memories with maxima",
            vec![(1, Some(2)), (1, Some(2))],
            vec![],
        ),
        ("eight of each", vec![(1, None); 8], vec![(1, None); 8]),
        ("no memory, one table", vec![], vec![(1, None)]),
        ("table minimum at u32::MAX", vec![], vec![(u32::MAX, None)]),
    ];
    for (label, memories, tables) in shapes {
        let bytes = storage(&memories, &tables);
        let r = scan(&bytes, &KnownBadHashes::default()).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(r.indicators, base.indicators, "{label}");
        assert_eq!(r.claimed_meta, base.claimed_meta, "{label}");
        assert_eq!(r.not_checked, NOT_CHECKED.to_vec(), "{label}");
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            serde_json::to_string(&scan(&bytes, &KnownBadHashes::default()).unwrap()).unwrap(),
            "{label} is deterministic",
        );
    }

    // A memory beyond the page ceiling may be rejected, but only as a typed
    // error with a stable code - never a panic and never a clean report.
    let oversize = storage(&[(65536, None)], &[]);
    if let Err(e) = scan(&oversize, &KnownBadHashes::default()) {
        assert!(
            [
                "too_large",
                "invalid_wasm",
                "not_core_module",
                "limit_exceeded"
            ]
            .contains(&e.code()),
            "{}",
            e.code()
        );
    }
}

// ---- #90 a start section is read, never run ----

/// type + func + export + optional start + the given code section + empty spec.
fn started(code: &[u8], start: Option<u32>) -> Vec<u8> {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    section(1, vec![1, 0x60, 0, 0], &mut m);
    section(3, vec![1, 0], &mut m);
    section(7, vec![1, 5, b'h', b'e', b'l', b'l', b'o', 0x00, 0], &mut m);
    if let Some(index) = start {
        let mut b = Vec::new();
        leb(index, &mut b);
        section(8, b, &mut m);
    }
    section(10, code.to_vec(), &mut m);
    let mut custom = Vec::new();
    name(SPEC.0, &mut custom);
    section(0, custom, &mut m);
    m
}

/// One exported function whose body traps at once (`unreachable`).
const TRAPPING_CODE: &[u8] = &[1, 4, 0, 0x00, 0x0f, 0x0b];
/// One exported function that never returns (`loop { br 0 }`).
const HANGING_CODE: &[u8] = &[1, 7, 0, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b];

#[test]
fn test_start_section_static_only() {
    // A start function runs on instantiation. Both bodies here would end the
    // process if anything executed them, so reaching a report at all is the
    // point: the scan is static.
    for (label, code) in [
        ("trapping", TRAPPING_CODE),
        ("non-terminating", HANGING_CODE),
    ] {
        let r = scan(&started(code, Some(0)), &KnownBadHashes::default())
            .unwrap_or_else(|e| panic!("{label} start: {e}"));
        assert!(r.indicators.is_empty(), "{label} start raised {r:?}");
        assert!(r.claimed_meta.spec_present);
        assert_eq!(r.ruleset_version, RULESET_VERSION);
        assert!(
            r.not_checked.contains(&"NC-RUNTIME-BEHAVIOR"),
            "{label} start: runtime behaviour is still declared unchecked"
        );
    }

    // Static only means the section changes nothing observable. The two reports
    // differ in the bytes they hash and nowhere else.
    let with = scan(&started(TRAPPING_CODE, Some(0)), &KnownBadHashes::default()).unwrap();
    let without = scan(&started(TRAPPING_CODE, None), &KnownBadHashes::default()).unwrap();
    assert_eq!(with.indicators, without.indicators);
    assert_eq!(with.claimed_meta, without.claimed_meta);
    assert_eq!(with.not_checked, without.not_checked);
    assert_ne!(with.wasm_sha256, without.wasm_sha256);

    // It is still read, not skipped: a start naming a function the module does
    // not have is a parse failure, not a silent pass.
    assert_eq!(
        scan(&started(TRAPPING_CODE, Some(7)), &KnownBadHashes::default()),
        Err(ScanError::Invalid),
    );
}

// ---- #91 component-model preamble ----

const COMPONENT_PREAMBLE: &[u8] = b"\0asm\x0d\x00\x01\x00";

#[test]
fn test_component_model_rejected_cleanly() {
    // A WASI component is a different format, not a damaged module. Intel maps
    // every error to unanalyzable, so the code has to say "not this format"
    // rather than borrow the code that means "these bytes are corrupt".
    let mut typed = COMPONENT_PREAMBLE.to_vec();
    typed.extend([0x01, 0x04, 0x01, 0x40, 0x00, 0x0b]); // a component type section

    let mut wraps_core = COMPONENT_PREAMBLE.to_vec();
    let inner = module(&[], &["hello"], &[SPEC]);
    section(0x00, inner, &mut wraps_core);

    let mut claims_spec = COMPONENT_PREAMBLE.to_vec();
    let mut custom = Vec::new();
    name(SPEC.0, &mut custom);
    section(0, custom, &mut claims_spec);

    let cases: Vec<&[u8]> = vec![COMPONENT_PREAMBLE, &typed, &wraps_core, &claims_spec];
    for bytes in cases {
        let err = scan(bytes, &KnownBadHashes::default())
            .expect_err("a component is never a scannable core module");
        assert_eq!(err, ScanError::NotCoreModule, "{bytes:?}");
        assert_eq!(err.code(), "not_core_module");
        assert_eq!(err.to_string(), "not_core_module");
    }

    // Embedding a valid Soroban module, or naming the spec section, does not
    // make a component scannable: no report is produced either way.
    assert!(parse(&claims_spec).is_err());

    // An unknown header is still corrupt input, distinguishable from a
    // component. None of these are a supported format we declined to analyse.
    for bytes in [
        b"\0asm\x0d\x00\x01\x01".as_slice(), // layer 0x0101 is not defined
        b"\0asm\x0e\x00\x01\x00".as_slice(), // the next version up, unknown here
        b"\0asm\x02\0\0\0".as_slice(),       // an unsupported module version
        b"\0asm".as_slice(),                 // cut short
        b"".as_slice(),
        b"not wasm at all".as_slice(),
    ] {
        assert_eq!(
            scan(bytes, &KnownBadHashes::default()),
            Err(ScanError::Invalid),
            "{bytes:?}"
        );
    }

    // The fix must not over-reject: a bare core module header still scans.
    assert!(scan(b"\0asm\x01\0\0\0", &KnownBadHashes::default()).is_ok());
}

// ---- #92 oversized claim sections ----

#[test]
fn test_custom_section_size_cap() {
    let bomb = vec![0xA5u8; MAX_SPEC_BYTES + 4096];
    let bound = MAX_SPEC_SECTIONS * MAX_SPEC_BYTES + MAX_ENV_META_SECTIONS * MAX_ENV_META_BYTES;

    // One oversized spec section, inside the whole-module cap: the section is
    // the author's claim and stays present, but none of its bytes are buffered
    // and nothing is decoded from it.
    let bytes = module(&[], &["f"], &[("contractspecv0", &bomb)]);
    assert!(
        bytes.len() < MAX_MODULE_BYTES,
        "the module cap alone does not stop this",
    );
    let r = scan(&bytes, &KnownBadHashes::default()).unwrap();
    assert!(r.claimed_meta.spec_present);
    assert!(
        r.indicators.is_empty(),
        "no S-NO-SPEC, and nothing invented"
    );
    assert_eq!(r.not_checked, NOT_CHECKED.to_vec());
    let parsed = parse(&bytes).unwrap();
    assert_eq!(parsed.spec_bodies, vec![Vec::<u8>::new()]);
    assert_eq!(retained(&parsed), 0);

    // The cap is inclusive, so a real large spec survives intact.
    let at_cap = vec![0u8; MAX_SPEC_BYTES];
    let bytes = module(&[], &["f"], &[("contractspecv0", &at_cap)]);
    assert_eq!(parse(&bytes).unwrap().spec_bodies, vec![at_cap]);
    // One byte more and it is dropped whole.
    let over = vec![0u8; MAX_SPEC_BYTES + 1];
    let bytes = module(&[], &["f"], &[("contractspecv0", &over)]);
    assert_eq!(parse(&bytes).unwrap().spec_bodies, vec![Vec::<u8>::new()]);

    // A metadata bomb of many oversized sections: still bounded, whatever the
    // count, and still a valid scan rather than an error.
    let many: Vec<(&str, &[u8])> = (0..8).map(|_| ("contractspecv0", &bomb[..])).collect();
    let bytes = module(&[], &["f"], &many);
    assert!(bytes.len() < MAX_MODULE_BYTES);
    let parsed = parse(&bytes).unwrap();
    assert_eq!(parsed.spec_bodies.len(), 8, "presence is per section");
    assert_eq!(retained(&parsed), 0);
    assert!(
        scan(&bytes, &KnownBadHashes::default())
            .unwrap()
            .indicators
            .is_empty()
    );

    // Both claim sections are capped, and an unreadable claim is an absent one:
    // a bomb placed before a legible `contractenvmetav0` cancels the claim
    // rather than letting whichever section happens to parse win.
    let readable = env_meta(0, 23, 0);
    let metas: Vec<(&str, &[u8])> = vec![
        ("contractenvmetav0", &bomb[..]),
        ("contractenvmetav0", &readable[..]),
        SPEC,
    ];
    let bytes = module(&[], &["f"], &metas);
    let r = scan(&bytes, &KnownBadHashes::default()).unwrap();
    let parsed = parse(&bytes).unwrap();
    assert_eq!(
        r.claimed_meta.protocol_version, None,
        "{:?}",
        parsed.env_meta_bodies
    );
    assert!(r.indicators.is_empty());
    assert_eq!(
        retained(&parsed),
        readable.len(),
        "only the legible claim is buffered, and it is not the one that decides",
    );

    // Nothing a hostile module declares pushes retained bytes past the cap.
    let fat: Vec<(&str, &[u8])> = (0..6)
        .flat_map(|_| {
            [
                ("contractspecv0", &bomb[..]),
                ("contractenvmetav0", &bomb[..]),
            ]
        })
        .collect();
    let parsed = parse(&module(&[], &["f"], &fat)).unwrap();
    assert!(
        retained(&parsed) <= bound,
        "{} bytes retained, cap is {bound}",
        retained(&parsed)
    );
}

/// Inputs shorter than the 8-byte preamble must reach a typed error rather than
/// a panic or a half-read module. The control matters as much as the rejections:
/// without a module that does parse, a fixture that never worked in the first
/// place would make every case below pass for free.
#[test]
fn test_truncated_and_invalid_magic() {
    let valid = module(&[], &["f"], &[SPEC]);
    assert_eq!(&valid[..8], b"\0asm\x01\0\0\0");
    assert!(parse(&valid).is_ok(), "the control module must parse");

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("0 bytes", vec![]),
        ("1 byte", b"\0".to_vec()),
        ("3 bytes of the magic", b"\0as".to_vec()),
        ("4 bytes, the magic alone", b"\0asm".to_vec()),
        ("4 bytes, wrong magic", b"wasm".to_vec()),
        ("7 bytes, preamble cut short", b"\0asm\x01\0\0".to_vec()),
        ("8 bytes, wrong magic", b"wasm\x01\0\0\0".to_vec()),
        ("8 bytes, text", b"not wasm".to_vec()),
    ];
    for (label, bytes) in cases {
        assert_eq!(parse(&bytes).err(), Some(ScanError::Invalid), "{label}");
        assert_eq!(
            scan(&bytes, &KnownBadHashes::default()).err(),
            Some(ScanError::Invalid),
            "{label}",
        );
    }
}

/// Only binary version 1 is a core module. Each case rewrites the version field
/// of one valid module, so the rejection can only come from the version.
#[test]
fn test_unsupported_wasm_version() {
    let valid = module(&[], &["f"], &[SPEC]);
    assert!(parse(&valid).is_ok(), "version 1 must parse");

    for version in [0u32, 2, 3, u32::MAX] {
        let mut bytes = valid.clone();
        bytes[4..8].copy_from_slice(&version.to_le_bytes());
        assert_eq!(
            parse(&bytes).err(),
            Some(ScanError::Invalid),
            "version {version:#x}",
        );
        assert_eq!(
            scan(&bytes, &KnownBadHashes::default()).err(),
            Some(ScanError::Invalid),
            "version {version:#x} via scan",
        );
    }
}
