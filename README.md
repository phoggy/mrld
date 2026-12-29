# Password Strength Estimation

A command-line tool that reports the estimated strength of a password/phrase, with the goal of encouraging and/or enforcing
use of strong ones. It builds on [zxcvbn](https://github.com/shssoichiro/zxcvbn-rs), and is stricter.

A simplified form is reported by default:
- rate the password/phrase from 1 to 4 by the time to crack it, and map that to an adjective:
  - 1 (less than a day) &rarr; "very weak", 2 (less than 90 days) &rarr; "weak", 3 (less than 10 years) &rarr; "good", 4
    &rarr; "strong"
- color the adjective to indicate desirability:
  - "very weak" &rarr; red, "weak" &rarr; yellow, "good" &rarr; blue, "strong" &rarr; green (_"mrld"_)
- judge that, and report the crack time, against one specific scenario - selected via `--use-case` and
  `--threat-level` (see below)

Options

```
  -u, --use-case    which use case to estimate crack time for: 'account' (a
                    service whose password hashing you don't control) or 'file'
                    (an Age-encrypted file/private key, at Age's default scrypt
                    work factor) (default: account)
  -l, --threat-level
                    how much guessing power to judge the strength verdict
                    against: 'casual', 'motivated', 'professional', or
                    'nation-state' (default: professional)
  -m, --multi-line  split output on multiple lines
  -n, --no-color    do not use color
  -t, --terse       minimize output
  -v, --verbose     output entire estimate as JSON
  --version         output version information
  --help            display usage information
```

The password/phrase is the first line of standard input. The exit status is 0 if it was rated, whatever the rating, 1 if the
options are wrong, or 2 if there was nothing to rate, or it is not valid UTF-8.

Example (adjective is not colored here)

```bash
$ echo "my password" | mrld
very weak (1/4) against professional attacker on account, less than a second to crack
```

Here's an example of verbose, multi-line output:

```bash
$ echo "my password" | mrld --verbose --multi-line
{
  "guesses": 25000,
  "guesses_log10": 4.3979400086720375,
  "crack_times": {
    "100_per_hour": "10 days",
    "10_per_second": "41 minutes",
    "10k_per_second": "2 seconds",
    "10B_per_second": "less than a second",
    "age_scrypt_1_core": "6 hours",
    "age_scrypt_32_cores": "13 minutes",
    "age_scrypt_128_cores": "3 minutes",
    "age_scrypt_1024_cores": "24 seconds",
    "age_scrypt_100000_cores": "less than a second"
  },
  "zxcvbn": {
    "guesses_log10": 5.041392685158225,
    "score": 1,
    "feedback": {
      "warning": "ThisIsSimilarToACommonlyUsedPassword",
      "suggestions": [
        "AddAnotherWordOrTwo"
      ]
    }
  },
  "use_case": "account",
  "threat_level": "professional",
  "level": 1,
  "description": "very weak",
  "report": [
    {
      "time": "10 days",
      "actor": "for casual attacker",
      "detail": "throttled online attack",
      "primary": false
    },
    {
      "time": "41 minutes",
      "actor": "for motivated attacker",
      "detail": "unthrottled online attack",
      "primary": false
    },
    {
      "time": "2 seconds",
      "actor": "if the account is breached and uses slow hashing",
      "detail": "a few GPUs",
      "primary": true
    },
    {
      "time": "less than a second",
      "actor": "if the account is breached and uses fast hashing",
      "detail": "a single GPU",
      "primary": true
    }
  ]
}
```

`crack_times` lists every built-in scenario for full transparency, regardless of `--use-case`. `report` is the
subset relevant to the selected `--use-case`, each entry naming which attacker tier it represents; `primary` marks
the entry (or entries, when hash choice rather than attacker capability is what's actually undetermined) that
`level`/`description` were computed against. `zxcvbn` has zxcvbn's own estimate, score (0-4) and advice. The password
itself is never in the output.

### Use cases and threat levels

`--use-case` picks which family of attack scenarios apply:

- `account` - a password protecting an account on a service whose password hashing you don't control: online
  login attempts (throttled and unthrottled) plus offline cracking if the account's password database is ever
  breached, split by whether that service hashes passwords slowly (e.g. bcrypt/scrypt) or quickly (e.g. unsalted
  MD5/SHA1).
- `file` - a password/passphrase protecting an Age-encrypted file or private key, cracked offline at Age's default
  scrypt work factor, across a range of attacker compute (1 to 100,000 cores).

`--threat-level` picks which attacker capability the strength verdict (`level`/`description`, and hence "safe to
use") is judged against - `casual` < `motivated` < `professional` < `nation-state`, in ascending guessing power.
For `file`, that is the number of CPU cores. For `account`, `casual` and `motivated` try to log in online, and the other two
have the password database of a breached service, so they are judged alike: by how fast one GPU guesses if the service used
a fast hash.

### Methodology and sources

mrld reports two independent things: how *guessable* a password is, and how long that translates to at a given
guessing rate. Both draw on real sources where one exists; where mrld had to make its own modeling choice, that's
called out explicitly rather than presented with the same authority.

**Guess counts** start from the [zxcvbn](https://github.com/shssoichiro/zxcvbn-rs) algorithm (Wheeler, D.L.,
["zxcvbn: Low-Budget Password Strength Estimation,"](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/wheeler)
USENIX Security Symposium, 2016), via the `zxcvbn` Rust crate. It finds patterns (dictionary words, l33t substitutions,
dates, keyboard walks, repeats, sequences) rather than counting characters. But it was made to tell which passwords can be
guessed online, in up to about 100,000 guesses. For more, it is generous with what it does not recognize, and with
separators: it takes `red green blue` to need 300 billion guesses.

So **mrld makes estimates of its own, and uses the lowest**. They multiply the guesses that each part needs, where:
- A word that zxcvbn does not know, e.g. of another language, is taken to be in a list of 100,000 words. (Longer than 14
  letters, it may be several, so it needs more.)
- One separator used throughout, and a word used again, add little. So do the symbols of a phone
  number, and digits or symbols in place of letters.
- An email or web address is never good, as whoever is after a password may know those that its owner uses.
- Text that looks random, such as a generated password, is left to zxcvbn. Random lowercase letters alone can be mistaken for
  words, and rated too low.

These rules are mrld's own, not drawn from a published source. **No estimate can know that a phrase is famous, or about you:**
a long quotation is rated as if its words were chosen at random, and so is a short phrase of another language. A phrase of 5 or more words that *were* chosen at random is the
best choice.

**mrld's displayed score is not zxcvbn's own score, and the two will disagree.** `zxcvbn` (and tools built
directly on it, like the [zxcvbn-ts demo](https://zxcvbn-ts.github.io/zxcvbn/demo/)) report a 0-4 score derived
from `guesses_log10` alone - fixed buckets regardless of who's attacking or how fast. mrld exposes that same
value too (`zxcvbn.score` in `--verbose` output, for reference), but the `level`/`description` it actually
reports - what drives the "very weak"/"weak"/"good"/"strong" adjective - is a different, deliberately redesigned
metric: crack time under the one specific scenario `--use-case`/`--threat-level` selected, bucketed by real-world
duration (`<1 day`, `<90 days`, `<10 years`, else). When that scenario is a breached account's offline crack,
which depends on whether the service hashes passwords slowly or quickly (unknown to us), the verdict assumes the
faster of the two, erring on the safe side: a password cracked in minutes once a fast-hashing service is breached
is not called strong just because a slow-hashing one would hold out for years. The two frequently diverge. For example, `bob barker17`
judged as `account`/`casual` has a zxcvbn score of 3 ("good"), but at a *casual* attacker's rate (100 guesses/hour,
throttled online), the ~35 million guesses that mrld estimates take about 40 years, which crosses mrld's own `>10 years`
threshold: `level` 4 ("strong"). mrld deliberately answers a narrower, more concrete question - how long would *this*
attacker actually take - rather than reporting a generic, scenario-agnostic bucket.

**`account`'s four base rates** - 100/hour (throttled online), 10/second (unthrottled online), 10,000/second
(offline, slow hash), and 10,000,000,000/second (offline, fast hash) - are `zxcvbn`'s own built-in reference
rates for these scenarios, not values mrld invented.

**`file`'s per-core baseline** (~1 guess/second/core) comes from Age's own documented scrypt work factor
(`log2(N)=18`): see [`scrypt.go`](https://github.com/FiloSottile/age/blob/main/scrypt.go) in the Age source.
Age says that is one second "on a modern machine", but one core of an Apple M4 Pro takes 0.38 seconds, so real
times may be a third of those reported.

**mrld's own modeling assumptions**, not independently sourced or validated:
- `file`'s multi-core/cluster tiers (32, 128, 1024, 100,000 cores) scale that per-core baseline linearly. The
  100,000-core tier assumes roughly 25.6TB of RAM in flight at once (100,000 &times; scrypt's ~256MB/guess at
  this work factor) - a real cost, offered as a plausible ceiling for nation-state-scale resourcing against a
  memory-hard hash, not a measured figure.
- The `casual`/`motivated`/`professional`/`nation-state` guessing-rate thresholds are mrld's own convention for
  grouping rates into a comparable vocabulary across both use cases - useful for relative comparison, not drawn
  from a published standard.

## Installation

**With Homebrew:**

```bash
brew install rayvn-central/tap/mrld
```

**With Nix:**

```bash
nix profile add github:phoggy/mrld
```

To run without installing:

```bash
nix run github:phoggy/mrld
```

Or check this project's GitHub Releases page for prebuilt binaries.

### Prerequisites for Nix

Only needed for the Nix install path above; skip this if you're using Homebrew or a prebuilt binary.

Requires [Nix](https://nixos.org/).

**Mac with Apple silicon:** Download and run the [Determinate Nix installer](https://dtr.mn/determinate-nix).

**Mac x86:**

```bash
curl -L https://nixos.org/nix/install | sh
```

**Linux:**

```bash
curl --proto '=https' --tlsv1.2 -sSf -L https://install.determinate.systems/nix | sh -s -- install
```

All installers create a `/nix` volume and take a few minutes to complete. Answer yes to any
prompts and allow any system dialogs that pop up. Once complete, open a new terminal before
continuing.

If you used the Mac x86 installer, enable flakes:

```bash
mkdir -p ~/.config/nix
echo 'experimental-features = nix-command flakes' >> ~/.config/nix/nix.conf
```

## Developers

This project uses [cargo-dist](https://opensource.axo.dev/cargo-dist/) to create releases.
