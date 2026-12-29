# Security

## Reporting a security problem

Please report it privately, not in a public issue: open the repo's
[Security tab](https://github.com/phoggy/mrld/security) and choose **Report a vulnerability**. Only the maintainer, and
anyone you or they add, can see the report.

Say what you found, which version (`mrld --version`), and how to reproduce it. You will be told
whether it is confirmed, and when a fix is released, and credited in the release's notes if you wish.

## Which versions get fixes

Only the latest release. To upgrade, run `brew upgrade mrld` or `nix profile upgrade mrld`.

## Checking who made a release

The tag of every release after 0.1.17 is signed with the maintainer's key, whose fingerprint is:

```
SHA256:ErAkumj15oZ7Fca6uchd7OIM7HN1SWI7o+wO7eCyxQA
```

The [rayvn site](https://rayvn.ink/rayvn/) shows it too, as rayvn's releases are signed with the same key: the two should
match. To check a release, put its version in place of `VERSION`:

```bash
git clone https://github.com/phoggy/mrld
cd mrld
echo 'phynix@phoggy.me ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMdhqok8jQdMwNgG1iDQMLDddxtH3JIwMYGx7UGgyIit' > ../release-signers
git -c gpg.ssh.allowedSignersFile=../release-signers tag -v vVERSION
```

It should say `Good "git" signature for phynix@phoggy.me`, with that fingerprint. Homebrew and Nix do not check this
signature when they install mrld.
