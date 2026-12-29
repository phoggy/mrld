//! Runs the program as valt does, which refuses the passphrases that it says are not at least "good".

use serde_json::Value;
use std::io::Write;
use std::process::{Command, Output, Stdio};

fn mrld(args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_mrld"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(input); // it may exit without reading it
    child.wait_with_output().unwrap()
}

fn verbose(use_case: &str, threat_level: &str, password: &str) -> Value {
    let args = ["--verbose", "--use-case", use_case, "--threat-level", threat_level];
    let output = mrld(&args, format!("{password}\n").as_bytes());
    assert_eq!(output.status.code(), Some(0), "{password}");
    assert!(output.stderr.is_empty(), "{password}");
    serde_json::from_slice(&output.stdout).unwrap()
}

fn level(use_case: &str, threat_level: &str, password: &str) -> u64 {
    verbose(use_case, threat_level, password)["level"].as_u64().unwrap()
}

#[test]
fn guessable_passphrases_are_not_good_for_a_file() {
    for password in [
        "1 2 3 4 5 6",
        "red green blue",
        "RedGreenBlue",
        "Schmetterling",
        "bibliothèque",
        "йцукенгшщз",
        "ありがとうございます",
        "(415) 555-1234",
        "john.smith@example.com",
        "john.smith1987@gmail.com",
        "max.mustermann@web.de",
        "https://www.example.com/",
        "Schm3tt3rl1ng!",
        "one two three four five six",
        "q w e r t y u i o p",
        "let it be let it be",
        "we are the champions",
        "twinkle twinkle little star",
        "happy birthday to you",
        "10 downing street",
        "Password1Password2Password3",
        "Summer2026!Summer2026!",
    ] {
        assert!(level("file", "professional", password) <= 2, "{password}");
    }
}

#[test]
fn random_ones_are_strong() {
    for password in [
        "bluish outflank tipoff sessions mulberry",
        "bluish-outflank-tipoff-sessions-mulberry",
        "bluishoutflanktipoffsessionsmulberry",
        "outflank tipoff sessions mulberry",
        "v7K#mQ2x!Rz9Lp&4Wd8T",
        "v7KamQ2xbRz9Lpc4Wd8T",
    ] {
        assert_eq!(level("file", "professional", password), 4, "{password}");
        assert!(level("file", "nation-state", password) >= 3, "{password}");
    }
    assert_eq!(level("account", "professional", "v7K#mQ2x!Rz9Lp&4Wd8T"), 4);
}

#[test]
fn four_short_random_words_are_good() {
    for password in ["uglyoutlinedduetcell", "ugly outlined duet cell", "Ugly-Outlined-Duet-Cell"] {
        assert!(level("file", "professional", password) >= 3, "{password}");
    }
}

#[test]
fn verbose_has_what_callers_read_but_not_the_password() {
    let password = "quokka-marmalade-37";
    for (use_case, primaries) in [("file", 1), ("account", 2)] {
        let json = verbose(use_case, "professional", password);
        assert!((1..=4).contains(&json["level"].as_u64().unwrap()));
        assert!(!json["description"].as_str().unwrap().is_empty());
        let report = json["report"].as_array().unwrap();
        for entry in report {
            assert!(["time", "actor", "detail"].iter().all(|key| entry[key].is_string()));
        }
        assert_eq!(report.iter().filter(|entry| entry["primary"] == true).count(), primaries);
        let text = json.to_string().to_lowercase();
        assert!(!["quokka", "marmalade", "37"].iter().any(|part| text.contains(part)), "{text}");
    }
}

#[test]
fn input_that_cannot_be_rated_fails() {
    for input in [&b""[..], b"\n", b"\r\n", b"secret\xff\xfe\n"] {
        let output = mrld(&["--verbose"], input);
        assert_eq!(output.status.code(), Some(2), "{input:?}");
        assert!(output.stdout.is_empty(), "{input:?}");
        let message = String::from_utf8(output.stderr).unwrap();
        assert!(message.starts_with("mrld: ") && !message.contains("secret"), "{message}");
    }
}

#[test]
fn only_the_first_line_is_rated_however_it_ends() {
    let plain = |input: &[u8]| mrld(&["-n", "-t"], input).stdout;
    let expected = plain(b"quokka-marmalade-37\n");
    for input in [&b"quokka-marmalade-37"[..], b"quokka-marmalade-37\r\n", b"quokka-marmalade-37\nmore\n"] {
        assert_eq!(plain(input), expected, "{input:?}");
    }
}

#[test]
fn wrong_options_fail() {
    for args in [["--use-case", "nothing"], ["--threat-level", "nobody"]] {
        assert_eq!(mrld(&args, b"x\n").status.code(), Some(1));
    }
}
