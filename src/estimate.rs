//! How many guesses a password would take: the lowest of three estimates.
//!
//! zxcvbn's own estimate is generous with what it does not recognize. It takes any text that is not in its lists (US
//! English words, names and common passwords) to need 10 guesses for each character, and adds a large amount for each
//! part it splits the text into, separators included. So 'red green blue', '1 2 3 4 5 6' and any long word of another
//! language seem hard to guess. The other two estimates only multiply the guesses that each part needs, take one
//! separator used throughout to add almost nothing, and take what could be a word to be one, as if in a list of
//! 100,000. They differ in what the parts are: those that zxcvbn finds in the whole text, or each word, number and
//! symbol of it.

use zxcvbn::matching::patterns::MatchPattern;
use zxcvbn::matching::Match;
use zxcvbn::{zxcvbn, Entropy};

/// zxcvbn's result can differ from one call to the next, as it depends on the order of its hash maps, so call it several
/// times and use the lowest. One call can miss that more than half the time, so 12 calls are too few: 1 run in 750 differed.
/// Long texts take longer, and what they need is far more than any threshold, so there are fewer calls for them.
fn calls(text: &str) -> usize {
    if text.chars().count() <= 50 { 48 } else { 12 }
}

/// zxcvbn rates only this many characters, so the others are not rated either.
const MAX_CHARS: usize = 100;

/// The guesses for one character, and the least for a part of the text, as zxcvbn has them.
const GUESSES_PER_CHAR: f64 = 10.0;
const MIN_PART_GUESSES: f64 = 50.0;

/// The log10 of the guesses for a word that is in none of zxcvbn's lists.
const UNKNOWN_WORD_LOG10: f64 = 5.0;

/// Few words are longer than this, so more letters add guesses: these may be several words.
const LONG_WORD: usize = 14;

/// The guesses for an email or web address: whoever is after a password may well know those that its owner uses.
const ADDRESS_GUESSES: f64 = 1e7;

/// The guesses for which letters were replaced by digits or symbols, as in 'p4ssw0rd'.
const SUBSTITUTIONS_GUESSES: f64 = 100.0;

/// Counting is easily guessed.
const NUMBER_WORDS: [&str; 12] =
    ["one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve"];

/// No more consonants than this follow each other in a word, except in very few.
const MAX_CONSONANTS: usize = 5;

pub struct Estimate {
    pub guesses: f64,
    /// zxcvbn's own result.
    pub zxcvbn: Entropy,
}

pub fn estimate(password: &str) -> Estimate {
    let password: String = password.chars().take(MAX_CHARS).collect();
    if password.is_empty() {
        return Estimate { guesses: 0.0, zxcvbn: zxcvbn("", &[]) };
    }

    let results: Vec<Entropy> = (0..calls(&password)).map(|_| zxcvbn(&password, &[])).collect();
    let parts = results.iter().map(|result| sequence_guesses(result.sequence())).fold(f64::INFINITY, f64::min);
    let lowest = results
        .into_iter()
        .min_by(|a, b| a.guesses_log10().total_cmp(&b.guesses_log10()))
        .expect("zxcvbn was called at least once");
    let mut guesses = 10f64.powf(lowest.guesses_log10());
    let plain = without_substitutions(&password);
    if is_address(&password) {
        guesses = guesses.min(ADDRESS_GUESSES);
    } else if !looks_random(&password) {
        guesses = guesses.min(parts).min(text_guesses(&password));
    }
    if plain != password && !looks_random(&plain) {
        guesses = guesses.min(text_guesses(&plain) * SUBSTITUTIONS_GUESSES);
    }
    Estimate { guesses: guesses.round(), zxcvbn: lowest }
}

/// Whether a password looks like random characters rather than words, numbers and what separates them: it has lowercase
/// letters, capitals and digits but no spaces, and at least half of what its letters could be is too short, or not
/// written as a word is. The other estimates would take some of it for words, or for separators.
fn looks_random(password: &str) -> bool {
    let has = |kind: fn(char) -> bool| password.chars().any(kind);
    if !(has(char::is_lowercase) && has(char::is_uppercase) && has(char::is_numeric)) || has(char::is_whitespace) {
        return false;
    }
    let runs = runs(password);
    let pieces: Vec<String> =
        runs.iter().filter(|run| run.chars().all(is_letter)).flat_map(|run| split_capitalized(run)).collect();
    let words = pieces.iter().filter(|piece| piece.chars().count() > 2 && could_be_word(piece)).count();
    words * 2 <= pieces.len()
}

/// The guesses for each part that zxcvbn split a text into, multiplied.
fn sequence_guesses(sequence: &[Match]) -> f64 {
    sequence
        .iter()
        .map(|part| match part.pattern {
            MatchPattern::BruteForce if part.token.chars().all(is_letter) => letters_guesses(&part.token),
            MatchPattern::BruteForce => text_guesses(&part.token),
            _ => (part.guesses.unwrap_or(u64::MAX) as f64).max(min_guesses(&part.token)),
        })
        .product()
}

/// The guesses for each word, number and run of symbols in a text, multiplied.
fn text_guesses(text: &str) -> f64 {
    let mut guesses = 1.0;
    let mut words: Vec<String> = Vec::new();
    let mut separator = String::new();
    for run in runs(text) {
        let first = run.chars().next().expect("a run is not empty");
        if is_letter(first) {
            let word = run.to_lowercase();
            if word.chars().count() > 1 && words.contains(&word) {
                guesses *= words.len().max(2) as f64; // which of the words before it
            } else {
                let is_number = NUMBER_WORDS.contains(&word.as_str());
                guesses *= if is_number { 10.0 } else { lowest_sequence(&run).min(letters_guesses(&run)) };
                words.push(word);
            }
        } else if first.is_numeric() {
            guesses *= if run.is_ascii() { lowest_sequence(&run) } else { unknown_guesses(&run) };
        } else if run != separator {
            guesses *= unknown_guesses(&run);
            separator = run;
        }
    }
    guesses.min(formatted_number_guesses(text)).min(spaced_letters_guesses(text))
}

/// The guesses for letters written apart, e.g. 'q w e r t y': those for them together, and for one of 10 ways to separate
/// them. Infinite for any other text.
fn spaced_letters_guesses(text: &str) -> f64 {
    let (letters, others): (Vec<String>, Vec<String>) =
        runs(text).into_iter().partition(|run| run.chars().all(is_letter));
    let apart = letters.len() > 2 && letters.iter().all(|run| run.chars().count() == 1);
    if apart && others.iter().all(|run| *run == others[0]) {
        lowest_sequence(&letters.concat()) * 10.0
    } else {
        f64::INFINITY
    }
}

/// The guesses for a number written with a few symbols or spaces, e.g. a phone number: those for its digits, and for one
/// of 100 ways to write it. Infinite for any other text.
fn formatted_number_guesses(text: &str) -> f64 {
    let digits: String = text.chars().filter(char::is_ascii_digit).collect();
    let others = text.chars().count() - digits.len();
    if digits.is_empty() || others > digits.len() || text.chars().any(is_letter) {
        return f64::INFINITY;
    }
    lowest_sequence(&digits) * if others > 0 { 100.0 } else { 1.0 }
}

/// Whether a text has the form of an email or web address.
fn is_address(text: &str) -> bool {
    let is_part = |part: &str| !part.is_empty() && part.chars().all(|c| is_letter(c) || c.is_numeric() || "._+-".contains(c));
    let is_host = |host: &str| {
        let (name, top) = host.rsplit_once('.').unwrap_or_default();
        is_part(name) && top.chars().count() > 1 && top.chars().all(is_letter) && !host.contains(char::is_uppercase)
    };
    let is_web = text.starts_with("http://") || text.starts_with("https://") || text.starts_with("www.");
    is_web && !text.contains(' ') || text.split_once('@').is_some_and(|(name, host)| is_part(name) && is_host(host))
}

/// Puts back the letters that digits or symbols are often used for, where they are between letters.
fn without_substitutions(text: &str) -> String {
    let letter = |c: char| match c {
        '0' => 'o',
        '1' | '!' => 'i',
        '3' => 'e',
        '4' | '@' => 'a',
        '5' | '$' => 's',
        '7' => 't',
        _ => c,
    };
    let chars: Vec<char> = text.chars().collect();
    let is_between = |i: usize| i > 0 && i + 1 < chars.len() && is_letter(chars[i - 1]) && is_letter(chars[i + 1]);
    chars.iter().enumerate().map(|(i, &c)| if is_between(i) { letter(c) } else { c }).collect()
}

/// The guesses for a run of only letters, or of only digits, by the parts that zxcvbn finds in it.
fn lowest_sequence(run: &str) -> f64 {
    (0..calls(run))
        .map(|_| {
            zxcvbn(run, &[])
                .sequence()
                .iter()
                .map(|part| match part.pattern {
                    MatchPattern::BruteForce if part.token.chars().all(is_letter) => letters_guesses(&part.token),
                    MatchPattern::BruteForce => unknown_guesses(&part.token),
                    _ => (part.guesses.unwrap_or(u64::MAX) as f64).max(min_guesses(&part.token)),
                })
                .product()
        })
        .fold(f64::INFINITY, f64::min)
}

/// The guesses for letters that zxcvbn does not recognize: those for a word, or for each of the words in 'RedGreen', if
/// they could be, else those for each letter.
fn letters_guesses(letters: &str) -> f64 {
    let words = split_capitalized(letters);
    let could_be_words = words.len() == 1 || words.iter().all(|word| word.chars().count() > 2);
    if could_be_words && words.iter().all(|word| could_be_word(word)) {
        words.iter().map(|word| word_guesses(word)).product()
    } else {
        unknown_guesses(letters)
    }
}

fn word_guesses(word: &str) -> f64 {
    let extra = word.chars().count().saturating_sub(LONG_WORD) as f64;
    unknown_guesses(word).min(10f64.powf(UNKNOWN_WORD_LOG10 + extra))
}

fn unknown_guesses(text: &str) -> f64 {
    GUESSES_PER_CHAR.powi(text.chars().count() as i32)
}

fn min_guesses(text: &str) -> f64 {
    if text.chars().count() == 1 { GUESSES_PER_CHAR } else { MIN_PART_GUESSES }
}

/// Whether letters are written as a word is, all in one case or capitalized, and could be pronounced. Random letters
/// often could not. Only the letters a-z are known to be consonants.
fn could_be_word(letters: &str) -> bool {
    let rest_is_lowercase = !letters.chars().skip(1).any(char::is_uppercase);
    let all_uppercase = !letters.chars().any(char::is_lowercase);
    let mut consonants = 0;
    let mut most_consonants = 0;
    for letter in letters.chars() {
        let consonant = letter.is_ascii_alphabetic() && !"aeiouyAEIOUY".contains(letter);
        consonants = if consonant { consonants + 1 } else { 0 };
        most_consonants = most_consonants.max(consonants);
    }
    (rest_is_lowercase || all_uppercase) && most_consonants <= MAX_CONSONANTS
}

/// Splits letters before each capital that follows a lowercase letter: 'RedGreen' into 'Red' and 'Green'.
fn split_capitalized(letters: &str) -> Vec<String> {
    split_where(letters, |previous, next| previous.is_lowercase() && next.is_uppercase())
}

/// Splits a text into runs of letters, of digits, and of anything else.
fn runs(text: &str) -> Vec<String> {
    let kind = |c: char| if is_letter(c) { 0 } else if c.is_numeric() { 1 } else { 2 };
    split_where(text, |previous, next| kind(previous) != kind(next))
}

fn split_where(text: &str, is_boundary: impl Fn(char, char) -> bool) -> Vec<String> {
    let mut parts: Vec<String> = Vec::new();
    let mut previous = None;
    for c in text.chars() {
        match (parts.last_mut(), previous) {
            (Some(part), Some(p)) if !is_boundary(p, c) => part.push(c),
            _ => parts.push(c.to_string()),
        }
        previous = Some(c);
    }
    parts
}

/// A letter of any alphabet, or an accent that is a character of its own.
fn is_letter(c: char) -> bool {
    c.is_alphabetic() || ('\u{300}'..='\u{36f}').contains(&c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits() {
        assert_eq!(runs("ab1-2 é"), ["ab", "1", "-", "2", " ", "é"]);
        assert_eq!(split_capitalized("RedGreenBLUE"), ["Red", "Green", "BLUE"]);
        assert!(runs("").is_empty());
    }

    #[test]
    fn never_more_than_zxcvbn() {
        for password in ["a", " ", "password", "correct horse battery staple", "zxcvbn", "Tr0ub4dour&3", "日本語"] {
            let estimate = estimate(password);
            assert!(estimate.guesses <= estimate.zxcvbn.guesses() as f64 * 1.0001, "{password}");
            assert!(estimate.guesses >= 1.0, "{password}");
        }
    }

    #[test]
    fn a_word_is_one_in_any_language() {
        for word in ["Schmetterling", "bibliothèque", "bibliothe\u{300}que", "йцукенгшщз", "ありがとうございます"] {
            assert!(estimate(word).guesses <= 100_000.0, "{word}: {}", estimate(word).guesses);
        }
    }

    #[test]
    fn a_repeated_word_or_separator_adds_little() {
        let once = estimate("melon-river").guesses;
        assert!(estimate("melon-river-melon-river").guesses <= once * 10.0);
        assert!(estimate("melon-river-").guesses <= once);
    }

    #[test]
    fn formats_add_little() {
        assert!(estimate("(415) 555-1234").guesses <= estimate("4155551234").guesses * 100.0);
        for address in ["john.smith@example.com", "Jo.Li1987@qq.com", "https://www.example.com/", "www.example.com"] {
            assert!(is_address(address) && estimate(address).guesses <= ADDRESS_GUESSES, "{address}");
        }
        for other in ["john@smith", "a@b@c.de", "a b@c.de", "v7K@mQ2xRz9.Lp4"] {
            assert!(!is_address(other), "{other}");
        }
        assert!(estimate("q w e r t y u i o p").guesses <= estimate("qwertyuiop").guesses.max(50.0) * 10.0);
    }

    #[test]
    fn substitutions_add_little() {
        assert_eq!(without_substitutions("Schm3tt3rl1ng!1"), "Schmetterling!1");
        assert!(estimate("Schm3tt3rl1ng!").guesses <= 1e8);
    }

    #[test]
    fn random_letters_are_not_a_word() {
        assert!(estimate("kqzvxjwptrgmbdnhsfcl").guesses > 1e18);
        assert!(estimate("qVnTzKbWxRjGmPdLhSfC").guesses > 1e15);
    }

    #[test]
    fn random_characters_are_not_discounted() {
        for password in ["mh5z31SGODbRsCB41TB@", "@78@yZChGAKIG@PjC4NN", "HTR@U8@A@Pkxm#boj1Xj"] {
            assert!(looks_random(password), "{password}");
        }
        for password in ["Password1Password2Password3", "MyDogRex2019!", "Summer2026!", "W3 Are The Champions", "red1-Blue2"] {
            assert!(!looks_random(password), "{password}");
        }
    }

    #[test]
    fn the_same_every_time() {
        for password in ["belly-therein-flank1|5", "peers-qwerty-6hra|8"] {
            let first = estimate(password).guesses;
            assert!((0..40).all(|_| estimate(password).guesses == first), "{password}");
        }
    }
}
