CAA presentation lines are short, and the critical flag is easy to misread.

![Checks](https://github.com/bde-labs/caa-rr-check/actions/workflows/checks.yml/badge.svg) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero dependencies](https://img.shields.io/badge/dependencies-zero-blue) ![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/caa-rr-check caa-rr-check samples/clean-caa.txt
pipx install git+https://github.com/bde-labs/caa-rr-check
python3 -B -m caa_rr_check samples/clean-caa.txt
```

The last command prints:

```text
L1 INFO issue: issuer ca.example params 0
L2 INFO iodef: scheme https host report.example
```

## What it checks

Checks flags, property tags, character strings, issuer domains, parameters, and accepted iodef URLs. Add `--name NAME` for an issuer verdict, including wildcard handling.

## Scope and non-goals

Reads one saved UTF-8 file containing CAA presentation lines. It does not query DNS, access the network, decode certificates, or send mail.

## Contributing

Issues, fixtures, and pull requests are welcome. Run `bash check` before submitting changes.
