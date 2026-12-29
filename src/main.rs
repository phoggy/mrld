mod estimate;

use argh::FromArgs;
use estimate::Estimate;
use serde::Serialize;
use serde_json::json;
use std::io::{self, BufRead, ErrorKind, Write};
use std::process::ExitCode;
use std::str::FromStr;

const NAME: &str = "mrld";
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Which use case to estimate crack time for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum UseCase {
    /// A service whose password hashing you don't control (online + generic offline
    /// scenarios).
    Account,
    /// An Age-encrypted file or private key, at Age's default scrypt work factor.
    File,
}

impl UseCase {
    fn label(self) -> &'static str {
        match self {
            UseCase::Account => "account",
            UseCase::File => "file",
        }
    }
}

impl FromStr for UseCase {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "account" => Ok(UseCase::Account),
            "file" => Ok(UseCase::File),
            _ => Err(format!("unknown use case: '{s}' (expected 'account' or 'file')")),
        }
    }
}

/// How much guessing power the caller wants the strength verdict (level/description, and
/// hence the safe/unsafe gate) judged against. Also used, per-scenario, to label each
/// crack-time report entry - see ThreatLevel::from_rate.
///
/// Declared in ascending order so the derived Ord matches real attacker capability: this is
/// relied on by primary_scenario's "pick the strongest scenario at or below the requested
/// level" selection.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ThreatLevel {
    Casual,
    Motivated,
    Professional,
    NationState,
}

impl ThreatLevel {
    /// Classifies a guess rate into a threat level, via one shared threshold table used for
    /// every crack-time scenario regardless of use case, so e.g. 1024 cores of scrypt (1024
    /// guesses/sec) and a 10B/sec fast-hash attack aren't both called "nation-state" despite
    /// differing by seven orders of magnitude. Thresholds are guesses/second < 1 / 1-100 /
    /// 100-100k / >= 100k, expressed here in guesses/hour (x3600) to keep every comparison
    /// integer-only.
    fn from_rate(guesses_per_hour: u64) -> Self {
        if guesses_per_hour < 3_600 {
            ThreatLevel::Casual
        } else if guesses_per_hour < 360_000 {
            ThreatLevel::Motivated
        } else if guesses_per_hour < 360_000_000 {
            ThreatLevel::Professional
        } else {
            ThreatLevel::NationState
        }
    }

    fn label(self) -> &'static str {
        match self {
            ThreatLevel::Casual => "casual",
            ThreatLevel::Motivated => "motivated",
            ThreatLevel::Professional => "professional",
            ThreatLevel::NationState => "nation-state",
        }
    }

    fn actor(self) -> String {
        format!("for {} attacker", self.label())
    }
}

impl FromStr for ThreatLevel {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "casual" => Ok(ThreatLevel::Casual),
            "motivated" => Ok(ThreatLevel::Motivated),
            "professional" => Ok(ThreatLevel::Professional),
            "nation-state" => Ok(ThreatLevel::NationState),
            _ => Err(format!(
                "unknown threat level: '{s}' (expected 'casual', 'motivated', 'professional', or 'nation-state')"
            )),
        }
    }
}

#[derive(FromArgs)]
/// A password/phrase strength estimator that, by default, outputs a simplified format
/// suitable for displaying alongside password/phrase input. The password/phrase is read
/// from the first line of stdin.
struct Args {
    /// which use case to estimate crack time for: 'account' (a service whose password
    /// hashing you don't control) or 'file' (an Age-encrypted file/private key, at Age's
    /// default scrypt work factor) (default: account)
    #[argh(option, long = "use-case", short = 'u', default = "UseCase::Account")]
    use_case: UseCase,

    /// how much guessing power to judge the strength verdict against: 'casual', 'motivated',
    /// 'professional', or 'nation-state' (default: professional)
    #[argh(option, long = "threat-level", short = 'l', default = "ThreatLevel::Professional")]
    threat_level: ThreatLevel,

    /// split output on multiple lines
    #[argh(switch, long = "multi-line", short = 'm')]
    multiline: bool,

    /// do not use color
    #[argh(switch, long = "no-color", short = 'n')]
    plain: bool,

    /// minimize output
    #[argh(switch, long = "terse", short = 't')]
    terse: bool,

    /// output entire estimate as JSON
    #[argh(switch, long = "verbose", short = 'v')]
    verbose: bool,

    /// output version information
    #[argh(switch, long = "version")]
    version: bool,
}

/// Exits with 0 if the password/phrase was rated, whatever its rating, or 2 if it could not be. (argh exits with 1 if
/// the options are wrong.)
fn main() -> ExitCode {
    let args: Args = argh::from_env();
    let output = if args.version { Ok(format!("{NAME} {VERSION}")) } else { read_password().map(|p| rate(&args, &p)) };
    match output.and_then(|text| write_line(&text)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            let _ = writeln!(io::stderr(), "{NAME}: {message}");
            ExitCode::from(2)
        }
    }
}

/// No error may contain any of the input.
fn read_password() -> Result<String, String> {
    match io::stdin().lock().lines().next() {
        Some(Ok(line)) if !line.is_empty() => Ok(line),
        Some(Err(error)) if error.kind() == ErrorKind::InvalidData => Err("the input is not valid UTF-8".to_string()),
        Some(Err(error)) => Err(format!("cannot read the input: {}", error.kind())),
        _ => Err("nothing to rate: the first line of the input is empty".to_string()),
    }
}

fn write_line(text: &str) -> Result<(), String> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{text}").and_then(|()| stdout.flush()).map_err(|error| format!("cannot write: {}", error.kind()))
}

fn rate(args: &Args, password: &str) -> String {
    let estimate = estimate::estimate(password);
    if args.verbose {
        verbose(args, &estimate)
    } else {
        summary(args, &estimate)
    }
}

/// A named crack-time scenario: a guess rate (expressed as guesses/hour so every scenario,
/// from a heavily throttled online login to a multi-core offline rig, is an integer, with no
/// special-casing for fractional guesses/second rates like 100/hour) plus how to describe it.
///
/// `actor_override`, when present, replaces the normal guesses/hour-derived attacker-type
/// label. It exists for account's offline pair: both scenarios need roughly the same (modest)
/// hardware, so what actually distinguishes them isn't attacker sophistication but the
/// account's own hash choice — labeling the fast-hash row "nation-state attacker" would wrongly
/// imply a bigger, more capable adversary is required, when really any ordinary attacker gets
/// the same outcome once the account is breached.
struct Scenario {
    key: &'static str,
    guesses_per_hour: u64,
    detail: &'static str,
    actor_override: Option<&'static str>,
}

const ACCOUNT_SCENARIOS: &[Scenario] = &[
    Scenario {
        key: "100_per_hour",
        guesses_per_hour: 100,
        detail: "throttled online attack",
        actor_override: None,
    },
    Scenario {
        key: "10_per_second",
        guesses_per_hour: 36_000,
        detail: "unthrottled online attack",
        actor_override: None,
    },
    Scenario {
        key: "10k_per_second",
        guesses_per_hour: 36_000_000,
        detail: "a few GPUs",
        actor_override: Some("if the account is breached and uses slow hashing"),
    },
    Scenario {
        key: "10B_per_second",
        guesses_per_hour: 36_000_000_000_000,
        detail: "a single GPU",
        actor_override: Some("if the account is breached and uses fast hashing"),
    },
];

/// Age's default scrypt work factor (log2(N)=18) is calibrated to take about one second per
/// guess on a single core: https://github.com/FiloSottile/age/blob/main/scrypt.go
/// Scrypt's memory-hardness (~256MB per guess at this work factor) makes parallelizing
/// expensive relative to a fast hash, but not impossible for a well-resourced attacker
/// willing to spend on RAM - hence the multiple core-count scenarios.
const FILE_SCENARIOS: &[Scenario] = &[
    Scenario {
        key: "age_scrypt_1_core",
        guesses_per_hour: 3_600,
        detail: "offline attack, scrypt hash, single core",
        actor_override: None,
    },
    Scenario {
        key: "age_scrypt_32_cores",
        guesses_per_hour: 115_200,
        detail: "offline attack, scrypt hash, 32 cores",
        actor_override: None,
    },
    Scenario {
        key: "age_scrypt_128_cores",
        guesses_per_hour: 460_800,
        detail: "offline attack, scrypt hash, 128 cores",
        actor_override: None,
    },
    Scenario {
        key: "age_scrypt_1024_cores",
        guesses_per_hour: 3_686_400,
        detail: "offline attack, scrypt hash, 1024 cores",
        actor_override: None,
    },
    // 100,000 cores needs ~25.6TB of RAM in flight at once (100,000 * 256MB/guess) - a real
    // cost, but not an implausible one for a nation-state-scale cluster. Lands right at the
    // professional/nation-state boundary (100,000 * 3600 = 360,000,000/hr).
    Scenario {
        key: "age_scrypt_100000_cores",
        guesses_per_hour: 360_000_000,
        detail: "offline attack, scrypt hash, 100,000-core cluster",
        actor_override: None,
    },
];

fn scenarios_for(use_case: UseCase) -> &'static [Scenario] {
    match use_case {
        UseCase::Account => ACCOUNT_SCENARIOS,
        UseCase::File => FILE_SCENARIOS,
    }
}

/// The scenario driving the summary level/description and default crack-time display: the
/// strongest scenario in this use case's list whose own rate-derived threat level is at or
/// below the one requested, so "professional" picks a comparable attacker for both use cases
/// (account's 10k_per_second; file's 1024-core scrypt) rather than an arbitrary,
/// separately-chosen scenario per use case. (For account, rating_seconds may then judge by a
/// faster one.) Scenarios are ordered weakest-to-strongest, so this is exactly "keep walking
/// forward while still within budget". Falls back to the
/// weakest scenario if even that already exceeds the requested level (e.g. 'casual' requested
/// for file, whose weakest tier - a single core - already rate-classifies as 'motivated').
fn primary_scenario(use_case: UseCase, threat_level: ThreatLevel) -> &'static Scenario {
    let scenarios = scenarios_for(use_case);
    let mut chosen = &scenarios[0];
    for scenario in scenarios {
        if ThreatLevel::from_rate(scenario.guesses_per_hour) <= threat_level {
            chosen = scenario;
        }
    }
    chosen
}

/// The crack time the verdict (level/description) is judged on: primary_scenario's, or, when that
/// scenario depends on the account's own (unknown to us) hash choice, the fastest of all such
/// scenarios - the same entries build_report marks primary. Since we can't know whether a service
/// hashes slowly or quickly, the verdict assumes the worse, erring on the safe side: a password
/// cracked in minutes once a fast-hashing service is breached is not called strong just because
/// a slow-hashing one would hold out for years.
fn rating_seconds(guesses: f64, use_case: UseCase, threat_level: ThreatLevel) -> u64 {
    let primary = primary_scenario(use_case, threat_level);
    if primary.actor_override.is_none() {
        return seconds_for(guesses, primary.guesses_per_hour);
    }
    scenarios_for(use_case)
        .iter()
        .filter(|scenario| scenario.actor_override.is_some())
        .map(|scenario| seconds_for(guesses, scenario.guesses_per_hour))
        .min()
        .expect("the primary scenario is itself an override scenario")
}

fn seconds_for(guesses: f64, guesses_per_hour: u64) -> u64 {
    // The conversion rounds down, and stops at u64::MAX, far beyond format_crack_time's largest threshold
    (guesses * 3600.0 / guesses_per_hour as f64) as u64
}

/// Formats a duration in seconds as a human-readable crack time. Matches zxcvbn's own
/// CrackTimeSeconds Display exactly for everything under ~1000 years (same MINUTE/HOUR/DAY/
/// MONTH/YEAR constants and pluralization), but - unlike zxcvbn, which collapses everything
/// past 100 years to the literal string "centuries" - keeps extending with human-graspable
/// units (thousand/million/billion years) instead of flattening wildly different multi-core
/// or multi-decade estimates into an identical, uninformative string.
fn format_crack_time(seconds: u64) -> String {
    const MINUTE: u64 = 60;
    const HOUR: u64 = MINUTE * 60;
    const DAY: u64 = HOUR * 24;
    const MONTH: u64 = DAY * 31;
    const YEAR: u64 = MONTH * 12;
    const THOUSAND_YEARS: u64 = YEAR * 1_000;
    const MILLION_YEARS: u64 = YEAR * 1_000_000;
    const BILLION_YEARS: u64 = YEAR * 1_000_000_000;
    const AGE_OF_UNIVERSE_YEARS: u64 = 13_800_000_000;

    if seconds < 1 {
        "less than a second".to_string()
    } else if seconds < MINUTE {
        format!("{seconds} second{}", if seconds > 1 { "s" } else { "" })
    } else if seconds < HOUR {
        let base = seconds / MINUTE;
        format!("{base} minute{}", if base > 1 { "s" } else { "" })
    } else if seconds < DAY {
        let base = seconds / HOUR;
        format!("{base} hour{}", if base > 1 { "s" } else { "" })
    } else if seconds < MONTH {
        let base = seconds / DAY;
        format!("{base} day{}", if base > 1 { "s" } else { "" })
    } else if seconds < YEAR {
        let base = seconds / MONTH;
        format!("{base} month{}", if base > 1 { "s" } else { "" })
    } else if seconds < THOUSAND_YEARS {
        let base = seconds / YEAR;
        format!("{base} year{}", if base > 1 { "s" } else { "" })
    } else if seconds < MILLION_YEARS {
        format!("{} thousand years", seconds / THOUSAND_YEARS)
    } else if seconds < BILLION_YEARS {
        format!("{} million years", seconds / MILLION_YEARS)
    } else if seconds < AGE_OF_UNIVERSE_YEARS.saturating_mul(YEAR) {
        format!("{} billion years", seconds / BILLION_YEARS)
    } else {
        "longer than the age of the universe".to_string()
    }
}

#[derive(Serialize)]
struct ReportEntry {
    time: String,
    actor: String,
    detail: &'static str,
    /// True for the single entry representing primary_scenario's pick for the requested
    /// threat level - the one actually driving the summary's level/description/crack-time -
    /// so callers can highlight it instead of guessing which row matches by comparing labels.
    primary: bool,
}

/// Builds the use-case-aware crack-time report: one entry per scenario, always - no collapsing.
/// Every scenario's `detail` is a distinct, hardcoded string, so two entries can never render as
/// true duplicates regardless of whether they share a rate-derived threat level; two scenarios
/// landing in the same tier (e.g. file's 1-core and 32-core, both "motivated") still show
/// meaningfully different crack times, which is real information worth keeping rather than
/// collapsing away.
///
/// `primary` marks the entry matching `primary_key` (primary_scenario's pick for the requested
/// threat level - the one actually driving the summary's level/description/crack-time), plus,
/// if that scenario has an actor_override, every other override scenario too. Overrides exist
/// precisely because rate alone doesn't distinguish them - account's offline pair takes roughly
/// the same hardware, and what actually determines which applies is the account's own (unknown
/// to us) hash choice. Once a threat level reaches into that hash-choice-dependent territory at
/// all, either scenario may be the real one.
fn build_report(guesses: f64, scenarios: &[Scenario], primary_key: &str) -> Vec<ReportEntry> {
    let primary_has_override =
        scenarios.iter().find(|s| s.key == primary_key).is_some_and(|s| s.actor_override.is_some());

    scenarios
        .iter()
        .map(|scenario| {
            let is_primary = scenario.key == primary_key
                || (primary_has_override && scenario.actor_override.is_some());
            let time = format_crack_time(seconds_for(guesses, scenario.guesses_per_hour));
            let actor = match scenario.actor_override {
                Some(text) => text.to_string(),
                None => ThreatLevel::from_rate(scenario.guesses_per_hour).actor(),
            };
            ReportEntry { time, actor, detail: scenario.detail, primary: is_primary }
        })
        .collect()
}

/// The estimate as JSON. It must never contain the password, so zxcvbn's sequence, which has every part of it, is left out.
fn verbose(args: &Args, estimate: &Estimate) -> String {
    let guesses = estimate.guesses;

    // Every scenario, regardless of the selected use case

    let mut crack_times = serde_json::Map::new();
    for scenario in ACCOUNT_SCENARIOS.iter().chain(FILE_SCENARIOS.iter()) {
        let time = format_crack_time(seconds_for(guesses, scenario.guesses_per_hour));
        crack_times.insert(scenario.key.to_string(), json!(time));
    }

    // The same crack-time-based level/description used in the default summary output (based on
    // -u/--use-case and -l/--threat-level), so callers parsing --verbose don't have to duplicate
    // describe()'s thresholds themselves, plus the use-case-aware report - see build_report - which
    // is what callers actually want to render per-scenario detail from. use_case/threat_level are
    // echoed back too since they determine what the verdict actually means (e.g. "good" against a
    // casual attacker is a different claim than "good" against a nation-state one).

    let primary = primary_scenario(args.use_case, args.threat_level);
    let (level, description, _color) = describe(rating_seconds(guesses, args.use_case, args.threat_level));
    let json = json!({
        "guesses": if guesses < 9e15 { json!(guesses as u64) } else { json!(guesses) }, // exact as an integer
        "guesses_log10": guesses.log10(),
        "crack_times": crack_times,
        "zxcvbn": {
            "guesses_log10": estimate.zxcvbn.guesses_log10(),
            "score": estimate.zxcvbn.score(),
            "feedback": estimate.zxcvbn.feedback(),
        },
        "use_case": args.use_case.label(),
        "threat_level": args.threat_level.label(),
        "level": level,
        "description": description,
        "report": build_report(guesses, scenarios_for(args.use_case), primary.key),
    });

    if args.multiline { format!("{json:#}") } else { json.to_string() }
}

/// Rates a crack-time estimate on a 1-4 scale, rather than using the raw zxcvbn score,
/// since the score's buckets are wide enough that e.g. "1 day to crack" and "centuries
/// to crack" both land in the same bucket. Keeping the displayed number and label tied
/// to the same classification avoids showing something like "weak (3/4)".
fn describe(seconds: u64) -> (u8, &'static str, Color) {
    const DAY: u64 = 60 * 60 * 24;
    const NINETY_DAYS: u64 = DAY * 90;
    const TEN_YEARS: u64 = DAY * 365 * 10;

    if seconds < DAY {
        (1, "very weak", RED)
    } else if seconds < NINETY_DAYS {
        (2, "weak", YELLOW)
    } else if seconds < TEN_YEARS {
        (3, "good", BLUE)
    } else {
        (4, "strong", BOLD_GREEN)
    }
}

/// The codes that a terminal takes for a color.
type Color = &'static str;

const RED: Color = "31";
const YELLOW: Color = "33";
const BLUE: Color = "34";
const BOLD_GREEN: Color = "1;32";

fn summary(args: &Args, estimate: &Estimate) -> String {
    let seconds = rating_seconds(estimate.guesses, args.use_case, args.threat_level);
    let crack_time = format_crack_time(seconds);
    let (level, name, color) = describe(seconds);
    let adjective = if args.plain { name.to_string() } else { format!("\x1b[{color}m{name}\x1b[0m") };

    // Terse mode is meant for parsing/embedding, not reading, so it has no prose. (It is in color unless told not to be.)
    if args.terse {
        return if args.multiline {
            format!("{adjective}\n({level}/4)\n{crack_time}")
        } else {
            format!("{adjective},{level},{crack_time}")
        };
    }

    let context = format!("against {} attacker on {}", args.threat_level.label(), args.use_case.label());

    if args.multiline {
        format!("{adjective} ({level}/4)\n{context}\n{crack_time} to crack")
    } else {
        format!("{adjective} ({level}/4) {context}, {crack_time} to crack")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 10^13 guesses: about 31 years at the slow-hash rate, but about 17 minutes at the fast one

    const GUESSES: f64 = 1e13;

    #[test]
    fn account_verdict_assumes_the_faster_hash_once_hash_choice_matters() {
        let seconds = rating_seconds(GUESSES, UseCase::Account, ThreatLevel::Professional);
        assert_eq!(seconds, seconds_for(GUESSES, 36_000_000_000_000));
        assert_eq!(describe(seconds).0, 1, "minutes to crack must be very weak");
    }

    #[test]
    fn online_account_verdict_is_unchanged() {
        let seconds = rating_seconds(GUESSES, UseCase::Account, ThreatLevel::Casual);
        assert_eq!(seconds, seconds_for(GUESSES, 100));
    }

    #[test]
    fn file_verdict_uses_the_primary_scenario() {
        let seconds = rating_seconds(GUESSES, UseCase::File, ThreatLevel::Professional);
        assert_eq!(seconds, seconds_for(GUESSES, 3_686_400));
    }
}
