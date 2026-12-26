#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use oas_learn_core::{clean_path, equal_fold, ln, parse_int, trim_space};
use serde_json::Value;

/// Each number with the bits of its logarithm, from docs/learnd/behaviour/learning.md.
const LOGARITHMS: [(u32, u64); 200] = [
    (1, 0x0000_0000_0000_0000),
    (2, 0x3fe6_2e42_fefa_39ef),
    (3, 0x3ff1_93ea_7aad_030a),
    (4, 0x3ff6_2e42_fefa_39ef),
    (5, 0x3ff9_c041_f7ed_8d33),
    (6, 0x3ffc_ab0b_fa2a_2002),
    (7, 0x3fff_2272_ae32_5a57),
    (8, 0x4000_a2b2_3f3b_ab73),
    (9, 0x4001_93ea_7aad_030b),
    (10, 0x4002_6bb1_bbb5_5516),
    (11, 0x4003_2ee3_b77f_374c),
    (12, 0x4003_e116_bcd3_9e7d),
    (13, 0x4004_8504_2b31_8c51),
    (14, 0x4005_1cca_16d7_bba8),
    (15, 0x4005_aa16_394d_481f),
    (16, 0x4006_2e42_fefa_39ef),
    (17, 0x4006_aa6b_c1fa_7f7a),
    (18, 0x4007_1f7b_3a6b_9186),
    (19, 0x4007_8e36_0604_b32c),
    (20, 0x4007_f742_7b73_e391),
    (21, 0x4008_5b2e_946f_aeb1),
    (22, 0x4008_ba74_773d_c5c8),
    (23, 0x4009_157d_fdd1_b3f0),
    (24, 0x4009_6ca7_7c92_2cf9),
    (25, 0x4009_c041_f7ed_8d33),
    (26, 0x400a_1094_eaf0_1acd),
    (27, 0x400a_5ddf_b803_8490),
    (28, 0x400a_a85a_d696_4a23),
    (29, 0x400a_f038_cbcd_fe1f),
    (30, 0x400b_35a6_f90b_d69b),
    (31, 0x400b_78ce_4891_2b5a),
    (32, 0x400b_b9d3_beb8_c86b),
    (33, 0x400b_f8d8_f4d5_b8d1),
    (34, 0x400c_35fc_81b9_0df6),
    (35, 0x400c_715a_530f_f3c5),
    (36, 0x400c_ab0b_fa2a_2002),
    (37, 0x400c_e328_ee3a_c7bd),
    (38, 0x400d_19c6_c5c3_41a8),
    (39, 0x400d_4ef9_6888_0dd6),
    (40, 0x400d_82d3_3b32_720d),
    (41, 0x400d_b565_458e_ac4e),
    (42, 0x400d_e6bf_542e_3d2d),
    (43, 0x400e_16f0_1614_ec11),
    (44, 0x400e_4605_36fc_5443),
    (45, 0x400e_740b_76a3_c9a4),
    (46, 0x400e_a10e_bd90_426c),
    (47, 0x400e_cd1a_2f90_f0b6),
    (48, 0x400e_f838_3c50_bb74),
    (49, 0x400f_2272_ae32_5a57),
    (50, 0x400f_4bd2_b7ac_1baf),
    (51, 0x400f_7460_ff51_00ff),
    (52, 0x400f_9c25_aaae_a949),
    (53, 0x400f_c328_6822_3cab),
    (54, 0x400f_e970_77c2_130c),
    (55, 0x4010_0782_59ba_fef3),
    (56, 0x4010_19f5_cb2a_6c50),
    (57, 0x4010_2c15_a1ad_9a59),
    (58, 0x4010_3de4_c5c6_464d),
    (59, 0x4010_4f65_f9c7_2979),
    (60, 0x4010_609b_dc65_328b),
    (61, 0x4010_7188_eb12_6c0d),
    (62, 0x4010_822f_8427_dceb),
    (63, 0x4010_9291_e8e3_181b),
    (64, 0x4010_a2b2_3f3b_ab73),
    (65, 0x4010_b292_9394_2975),
    (66, 0x4010_c234_da4a_23a6),
    (67, 0x4010_d19a_f128_112d),
    (68, 0x4010_e0c6_a0bb_ce39),
    (69, 0x4010_efb9_9d94_1abb),
    (70, 0x4010_fe75_8967_4121),
    (71, 0x4011_0cfb_f424_d6c9),
    (72, 0x4011_1b4e_5cf4_573f),
    (73, 0x4011_296e_3322_2fe6),
    (74, 0x4011_375c_d6fc_ab1c),
    (75, 0x4011_451b_9aa2_075c),
    (76, 0x4011_52ab_c2c0_e812),
    (77, 0x4011_600e_874c_323c),
    (78, 0x4011_6d45_1423_4e29),
    (79, 0x4011_7a50_89af_b173),
    (80, 0x4011_8731_fd78_8044),
    (81, 0x4011_93ea_7aad_030b),
    (82, 0x4011_a07b_02a6_9d65),
    (83, 0x4011_ace4_8d62_e482),
    (84, 0x4011_b928_09f6_65d4),
    (85, 0x4011_c546_5ef8_a30a),
    (86, 0x4011_d140_6ae9_bd46),
    (87, 0x4011_dd17_0492_3fd2),
    (88, 0x4011_e8ca_fb5d_7160),
    (89, 0x4011_f45d_17ae_8af6),
    (90, 0x4011_ffce_1b31_2c10),
    (91, 0x4012_0b1e_c125_5cbe),
    (92, 0x4012_164f_bea7_6874),
    (93, 0x4012_2161_c2f3_d670),
    (94, 0x4012_2c55_77a7_bf99),
    (95, 0x4012_372b_80fd_bce3),
    (96, 0x4012_41e4_7e07_a4f8),
    (97, 0x4012_4c81_08e5_4bf8),
    (98, 0x4012_5701_b6f8_746a),
    (99, 0x4012_6167_1916_1d2b),
    (100, 0x4012_6bb1_bbb5_5516),
    (1000, 0x401b_a18a_998f_ffa0),
    (2000, 0x401e_6752_f96f_46de),
    (3000, 0x4020_0342_9c1d_a031),
    (4000, 0x4020_968d_aca7_470e),
    (5000, 0x4021_08cd_8bc5_b177),
    (6000, 0x4021_6626_cc0d_43d0),
    (7000, 0x4021_b513_a28e_4b1b),
    (8000, 0x4021_f971_dc96_eaad),
    (9000, 0x4022_35bf_eb73_4093),
    (10000, 0x4022_6bb1_bbb5_5516),
    (11000, 0x4022_9c7e_3aa7_cda3),
    (12000, 0x4022_c90a_fbfc_e76f),
    (13000, 0x4022_f206_5794_62e4),
    (14000, 0x4023_17f7_d27d_eeba),
    (15000, 0x4023_3b4a_db1b_51d8),
    (16000, 0x4023_5c56_0c86_8e4c),
    (17000, 0x4023_7b60_3d46_9faf),
    (18000, 0x4023_98a4_1b62_e432),
    (19000, 0x4023_b452_ce49_2c9b),
    (20000, 0x4023_ce95_eba4_f8b4),
    (21000, 0x4023_e790_f1e3_eb7c),
    (22000, 0x4023_ff62_6a97_7142),
    (23000, 0x4024_1624_cc3c_6ccc),
    (24000, 0x4024_2bef_2bec_8b0e),
    (25000, 0x4024_40d5_cac3_631d),
    (26000, 0x4024_54ea_8784_0683),
    (27000, 0x4024_683d_3ac8_e0f4),
    (28000, 0x4024_7adc_026d_9259),
    (29000, 0x4024_8cd3_7fbb_7f58),
    (30000, 0x4024_9e2f_0b0a_f577),
    (31000, 0x4024_aef8_deec_4aa7),
    (32000, 0x4024_bf3a_3c76_31eb),
    (33000, 0x4024_cefb_89fd_6e04),
    (34000, 0x4024_de44_6d36_434e),
    (35000, 0x4024_ed1b_e18b_fcc1),
    (36000, 0x4024_fb88_4b52_87d1),
    (37000, 0x4025_098f_8856_b1bf),
    (38000, 0x4025_1736_fe38_d03a),
    (39000, 0x4025_2483_a6ea_0346),
    (40000, 0x4025_317a_1b94_9c53),
    (41000, 0x4025_3e1e_9e2b_aae4),
    (42000, 0x4025_4a75_21d3_8f1b),
    (43000, 0x4025_5681_524d_3ad4),
    (44000, 0x4025_6246_9a87_14e1),
    (45000, 0x4025_6dc8_2a70_f239),
    (46000, 0x4025_7908_fc2c_106b),
    (47000, 0x4025_840b_d8ac_3bfe),
    (48000, 0x4025_8ed3_5bdc_2ead),
    (49000, 0x4025_9961_f854_9666),
    (50000, 0x4025_a3b9_fab3_06bc),
    (51000, 0x4025_addd_8c9c_4010),
    (52000, 0x4025_b7ce_b773_aa22),
    (53000, 0x4025_c18f_66d0_8efb),
    (54000, 0x4025_cb21_6ab8_8493),
    (55000, 0x4025_d486_79a5_7f49),
    (56000, 0x4025_ddc0_325d_35f8),
    (57000, 0x4025_e6d0_1d9e_ccfd),
    (58000, 0x4025_efb7_afab_22f7),
    (59000, 0x4025_f878_49ab_948c),
    (60000, 0x4026_0113_3afa_9916),
    (61000, 0x4026_0989_c251_35d7),
    (62000, 0x4026_11dd_0edb_ee46),
    (63000, 0x4026_1a0e_4139_8bde),
    (64000, 0x4026_221e_6c65_d58a),
    (65000, 0x4026_2a0e_9692_148b),
    (66000, 0x4026_31df_b9ed_11a3),
    (67000, 0x4026_3992_c55c_0867),
    (68000, 0x4026_4128_9d25_e6ec),
    (69000, 0x4026_48a2_1b92_0d2d),
    (70000, 0x4026_5000_117b_a060),
    (71000, 0x4026_5743_46da_6b35),
    (72000, 0x4026_5e6c_7b42_2b70),
    (73000, 0x4026_657c_6659_17c3),
    (74000, 0x4026_6c73_b846_555e),
    (75000, 0x4026_7353_1a19_037e),
    (76000, 0x4026_7a1b_2e28_73d9),
    (77000, 0x4026_80cc_906e_18ee),
    (78000, 0x4026_8767_d6d9_a6e5),
    (79000, 0x4026_8ded_919f_d88a),
    (80000, 0x4026_945e_4b84_3ff2),
    (81000, 0x4026_9aba_8a1e_8155),
    (82000, 0x4026_a102_ce1b_4e82),
    (83000, 0x4026_a737_9379_7211),
    (84000, 0x4026_ad59_51c3_32ba),
    (85000, 0x4026_b368_7c44_5155),
    (86000, 0x4026_b965_823c_de73),
    (87000, 0x4026_bf50_cf11_1fb9),
    (88000, 0x4026_c52a_ca76_b880),
    (89000, 0x4026_caf3_d89f_454b),
    (90000, 0x4026_d0ac_5a60_95d8),
    (91000, 0x4026_d654_ad5a_ae2f),
    (92000, 0x4026_dbed_2c1b_b40a),
    (93000, 0x4026_e176_2e41_eb08),
    (94000, 0x4026_e6f0_089b_df9d),
    (95000, 0x4026_ec5b_0d46_de42),
    (96000, 0x4026_f1b7_8bcb_d24c),
    (97000, 0x4026_f705_d13a_a5cc),
    (98000, 0x4026_fc46_2844_3a05),
    (99000, 0x4027_0178_d953_0e66),
    (100000, 0x4027_069e_2aa2_aa5b),
];

/// FNV-1a over the bits of the logarithms of all integers from `first` to `last`.
fn checksum(first: u32, last: u32) -> u64 {
    let mut sum = 0xcbf2_9ce4_8422_2325_u64;
    for n in first..=last {
        for byte in ln(f64::from(n)).to_bits().to_le_bytes() {
            sum = (sum ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3);
        }
    }
    sum
}

/// The lines of a file with recorded steps or answers.
fn lines(name: &str) -> Vec<Value> {
    let folder = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tools/learnd-oracle/texts"
    );
    std::fs::read_to_string(format!("{folder}/{name}"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn number(value: &Value) -> u32 {
    u32::try_from(value.as_u64().unwrap()).unwrap()
}

#[test]
fn ln_has_the_bits_of_go() {
    assert_eq!(ln(1.0).to_bits(), 0);
    for (n, bits) in LOGARITHMS {
        assert_eq!(ln(f64::from(n)).to_bits(), bits, "ln({n})");
    }
    assert_eq!(checksum(1, 3), 0x8201_68ba_989a_177d);
    assert_eq!(checksum(1, 100_000), 0x6f81_069e_0176_f219);
}

#[test]
fn space_is_trimmed_like_in_go() {
    let spaces = ('\u{9}'..='\u{d}').chain('\u{2000}'..='\u{200a}').chain([
        ' ', '\u{85}', '\u{a0}', '\u{1680}', '\u{2028}', '\u{2029}', '\u{202f}', '\u{205f}',
        '\u{3000}',
    ]);
    let mut all = String::new();
    for space in spaces {
        let code = u32::from(space);
        let text = format!("{space}a{space}b{space}{space}");
        assert_eq!(trim_space(&text), format!("a{space}b"), "U+{code:04X}");
        all.push(space);
    }
    assert_eq!(all.chars().count(), 25);
    assert_eq!(trim_space(&all), "");
    assert_eq!(trim_space(&format!("{all}x{all}")), "x");
    assert_eq!(trim_space(""), "");
    for other in ['\u{200b}', '\u{feff}'] {
        let text = format!("{other}a{other}");
        assert_eq!(trim_space(&text), text);
        assert_eq!(trim_space(&format!(" {text} ")), text);
    }
}

#[test]
fn folding_covers_the_long_s_and_the_kelvin_sign() {
    for (a, b) in [
        ("", ""),
        ("ſource", "source"),
        ("ſOURCE", "Source"),
        ("\u{212a}", "k"),
        ("\u{212a}", "K"),
        ("parametername", "parameterName"),
        ("ß", "ß"),
        ("ä", "Ä"),
        ("ς", "Σ"),
    ] {
        assert!(equal_fold(a, b), "{a} {b}");
        assert!(equal_fold(b, a), "{b} {a}");
    }
    for (a, b) in [
        ("source ", "source"),
        ("source", ""),
        ("ß", "ss"),
        ("ß", "s"),
        ("@", "`"),
        ("[", "{"),
    ] {
        assert!(!equal_fold(a, b), "{a} {b}");
        assert!(!equal_fold(b, a), "{b} {a}");
    }
}

/// Every character against every ASCII character: a fixed ASCII word is compared exactly.
#[test]
fn only_two_other_characters_fold_to_ascii() {
    for ascii in '\0'..='\u{7f}' {
        let one = ascii.to_string();
        let equal: Vec<char> = (char::MIN..=char::MAX)
            .filter(|c| equal_fold(c.encode_utf8(&mut [0; 4]), &one))
            .collect();
        let mut expected = vec![ascii.to_ascii_uppercase()];
        if ascii.is_ascii_alphabetic() {
            expected.push(ascii.to_ascii_lowercase());
        }
        match ascii {
            's' | 'S' => expected.push('ſ'),
            'k' | 'K' => expected.push('\u{212a}'),
            _ => {}
        }
        assert_eq!(equal, expected);
    }
}

#[test]
fn a_dotted_i_folds_to_itself() {
    for special in ["\u{130}", "\u{131}"] {
        assert!(equal_fold(special, special));
        assert!(!equal_fold(special, "i"));
        assert!(!equal_fold(special, "I"));
        assert!(!equal_fold("i", special));
        assert!(!equal_fold("I", special));
    }
    assert!(!equal_fold("\u{130}", "\u{131}"));
    assert!(!equal_fold("\u{130}", "i\u{307}"));
}

#[test]
fn a_path_is_cleaned() {
    let cases: [(&[u8], &[u8]); 26] = [
        (b"/a/../.env", b"/.env"),
        (b"//x/", b"/x"),
        (b"/../.env", b"/.env"),
        (b"/./x", b"/x"),
        (b"", b"."),
        (b"a/..", b"."),
        (b"../a", b"../a"),
        (b"/", b"/"),
        (b"/a/b/..", b"/a"),
        (b"/...", b"/..."),
        (b"///", b"/"),
        (b".", b"."),
        (b"./", b"."),
        (b"..", b".."),
        (b"/..", b"/"),
        (b"/../../a", b"/a"),
        (b"../../a/..", b"../.."),
        (b"../a/../../b", b"../../b"),
        (b"a/../../b", b"../b"),
        (b"a//b/./c/", b"a/b/c"),
        (b"a/b/../../c", b"c"),
        (b"/a/b/../../../c", b"/c"),
        (b"/.a/..b/c..", b"/.a/..b/c.."),
        (b"/\xff/\x00/../\xc4", b"/\xff/\xc4"),
        (b"\xff\xfe", b"\xff\xfe"),
        (b"/a\\..\\b", b"/a\\..\\b"),
    ];
    for (path, expected) in cases {
        let clean = clean_path(path);
        assert_eq!(clean, expected, "{}", path.escape_ascii());
        assert_eq!(clean_path(&clean), clean, "{}", path.escape_ascii());
    }
}

#[test]
fn numbers_can_have_a_sign_but_no_underscore() {
    for (text, expected) in [
        ("5", 5),
        ("+5", 5),
        ("-1", -1),
        ("007", 7),
        ("-0", 0),
        ("9223372036854775807", i64::MAX),
        ("-9223372036854775808", i64::MIN),
    ] {
        assert_eq!(parse_int(text), Some(expected), "{text}");
    }
    for text in [
        "",
        "+",
        "-",
        "+-1",
        "1_0",
        " 1",
        "1 ",
        "0x1",
        "1.0",
        "٣",
        "9223372036854775808",
        "-9223372036854775809",
    ] {
        assert_eq!(parse_int(text), None, "{text}");
    }
}

#[test]
fn the_recorded_answers_are_equal() {
    let steps = lines("04-logarithm.steps.jsonl");
    let answers = lines("04-logarithm.answers.jsonl");
    let (mut values, mut sums) = (0, 0);
    for step in &steps {
        // The first step only starts the services and has no answer.
        if step.get("start").is_some() {
            continue;
        }
        let answer = answers
            .iter()
            .find(|answer| answer["id"] == step["id"] && answer["step"] == step["step"])
            .unwrap();
        let answer = &answer["answers"][0]["value"];
        if let Some(numbers) = step.get("ln") {
            let bits: Vec<String> = numbers
                .as_array()
                .unwrap()
                .iter()
                .map(|n| format!("{:016x}", ln(f64::from(number(n))).to_bits()))
                .collect();
            values += bits.len();
            assert_eq!(serde_json::json!(bits), *answer);
        } else {
            let range = &step["ln_sum"];
            let sum = checksum(number(&range[0]), number(&range[1]));
            sums += 1;
            assert_eq!(format!("{sum:016x}"), answer.as_str().unwrap());
        }
    }
    assert_eq!((values, sums, answers.len()), (200, 2, 3));
}
