# SpiderCob Code Review Template

Shared baseline for `REVIEW.md` across SpiderCob repositories and for reviewing bot-authored PRs before merge.

## 1. Correctness and Scope
- Verify the change solves the stated problem without unrelated edits, dead code, or debug artifacts.
- Check edge cases, error handling, nil/None handling, timeouts, and concurrency safety.
- Confirm backwards compatibility for public APIs, CLI flags, config schemas, and GitHub Action inputs/outputs.

## 2. Security and Secrets (SpiderCob Standard)
- No hardcoded secrets, tokens, API keys, credentials, or real PII in code, tests, or fixtures.
- Validate untrusted inputs, file paths, shell arguments, and regexes (check for ReDoS on pattern scanners).
- Review new or updated dependencies for necessity, version pinning, and known vulnerabilities.
- Check permissions, least privilege (especially GitHub Actions `permissions:`), and safe defaults.

## 3. Tests and Verification
- New behavior and bug fixes have targeted unit/integration tests covering both happy paths and failure cases.
- Existing test suites, linters, type checks, and builds pass without skipped or weakened assertions.
- Check for false-positive or false-negative regressions on DLP/CVE/security scanning rules.

## 4. Maintainability and Documentation
- Keep functions small, clear, and consistent with repo conventions.
- Update README, setup docs, config examples, or changelogs when user-facing behavior changes.

## 5. Repo-Specific Checks

### Local verification
- In a virtual environment, install the test extras with `python -m pip install -e '.[dev]'` and run `python -m pytest -q`.
- For packaging changes, build a wheel with `python -m pip wheel --no-deps --wheel-dir /tmp/dlp-patterns-wheels .`.
- This repo does not configure a linter, type checker, or GitHub Actions workflow; do not report those checks as passing. Review Python 3.9 compatibility, especially for new syntax and standard-library APIs.

### Review checklist
- **Packaging:** Keep the core package free of required runtime dependencies. Faker is optional (`[fuzz]`); `fuzz()` must fall back to redaction when Faker is absent.
- **Detection:** For changes to `_engine.py`, cover synthetic positives and near misses, including long non-matches for regexes. Check capture spans, validators, entropy gates, required context, and context scores where relevant. Make sure `secrets_only` still excludes PII and sensitive-keyword findings.
- **Sensitive output:** Keep `Finding.raw` out of repr, serialization, and CLI output. Check that masking, redaction, and any displayed context do not expose the original match.
- **CLI compatibility:** Preserve documented `dlp-scan` flags, JSON output, and exit codes across input modes. By default any CRITICAL finding exits 1; `--min-confidence` changes only which CRITICAL findings trigger exit 1, not what is reported.
- **File and history scanning:** Preserve symlink protections and directory skip rules for binaries, lockfiles, and vendor directories. History scanning should scan added lines, default to secrets only, and not modify the repository.
- **Live verification:** Keep `verify()` and `--verify` opt-in, with read-only provider calls, bounded timeouts, and mocked network tests. Do not verify webhooks. Keep network failures distinct from explicit authentication rejection.
- **Credential pairing:** Pair AWS and Twilio components only within the same input, file, or commit-and-file scope as applicable. Missing partners (or missing session tokens for temporary AWS credentials) must remain unverifiable.
