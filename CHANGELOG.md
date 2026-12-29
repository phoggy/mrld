# Changelog

## 0.1.18

### Changed

- mrld is stricter. zxcvbn, which it builds on, is generous with what it doesn't recognize and with separators, so mrld now makes
  estimates of its own too, and uses the lowest: `red green blue`, `1 2 3 4 5 6`, a long word of another language, a phone number
  or a repeated phrase are no longer "good". Randomly generated passphrases and passwords are rated much as before.
- `--verbose` no longer has the password in it: zxcvbn's `sequence` is gone. Its own estimate, score and advice are now in
  `zxcvbn`.
- If there is nothing to rate, or it isn't valid UTF-8, mrld says so and exits with 2.

### Fixed

- The same password always gets the same rating.
- Estimates larger than about 10^19 guesses are no longer cut short.
- The README is correct about how passwords are rated.
- Dependencies are up to date, and one that is no longer maintained is gone.
- Release tags are signed: see [SECURITY.md](https://github.com/phoggy/mrld/blob/main/SECURITY.md#checking-who-made-a-release).
