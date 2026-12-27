"""Tests for dlp-patterns."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import dlp_patterns
from dlp_patterns import Scanner, ScanResult
from dlp_patterns.__main__ import _has_symlink, main


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture
def scanner():
    return Scanner()


# ── Credit card ───────────────────────────────────────────────────────────────

def test_credit_card_visa(scanner):
    r = scanner.scan("Payment: 4111 1111 1111 1111 exp 09/27")
    assert any(f.type == "credit_card" for f in r.critical)

def test_credit_card_mastercard(scanner):
    r = scanner.scan("card: 5500 0000 0000 0004")
    assert any(f.type == "credit_card" for f in r.critical)

def test_credit_card_invalid_luhn_rejected(scanner):
    r = scanner.scan("bad card: 4111 1111 1111 1112")
    assert not any(f.type == "credit_card" for f in r.critical)

def test_credit_card_test_number_flagged(scanner):
    # Luhn-valid test cards still detected (caller decides how to handle)
    r = scanner.scan("Luhn test card: 4111111111111111")
    assert any(f.type == "credit_card" for f in r.critical)


# ── SSN ───────────────────────────────────────────────────────────────────────

def test_ssn_valid(scanner):
    r = scanner.scan("SSN: 432-78-9012")
    assert any(f.type == "ssn" for f in r.critical)

def test_ssn_area_000_rejected(scanner):
    r = scanner.scan("SSN: 000-12-3456")
    assert not any(f.type == "ssn" for f in r.critical)

def test_ssn_area_666_rejected(scanner):
    r = scanner.scan("SSN: 666-12-3456")
    assert not any(f.type == "ssn" for f in r.critical)

def test_ssn_area_900_rejected(scanner):
    r = scanner.scan("SSN: 900-12-3456")
    assert not any(f.type == "ssn" for f in r.critical)

def test_ssn_repeated_digits_rejected(scanner):
    r = scanner.scan("SSN: 111-11-1111")
    assert not any(f.type == "ssn" for f in r.critical)


# ── AWS keys ──────────────────────────────────────────────────────────────────

def test_aws_access_key(scanner):
    r = scanner.scan("aws_access_key_id = AKIAIOSFODNN7EXAMPLE")
    assert any(f.type == "aws_access_key" for f in r.critical)

def test_aws_asia_prefix(scanner):
    # ASIA + exactly 16 uppercase/digit chars (total 20), followed by comma for word boundary
    r = scanner.scan("key: ASIAIOSFODNN7EXAMPLE,")
    assert any(f.type == "aws_access_key" for f in r.critical)


# ── GitHub token ─────────────────────────────────────────────────────────────

def test_github_pat(scanner):
    # ghp_ + exactly 36 alphanumeric chars (high entropy so entropy gate passes)
    token = "ghp_9aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX"
    assert len(token) == 40  # ghp_(4) + 36
    r = scanner.scan(f"GITHUB_TOKEN={token}")
    assert any(f.type == "github_token" for f in r.critical)


# ── Email ─────────────────────────────────────────────────────────────────────

def test_email_detected(scanner):
    r = scanner.scan("Contact alice@company.com for details")
    assert any(f.type == "email" for f in r.medium)

def test_email_masked(scanner):
    r = scanner.scan("alice@company.com")
    f = next(x for x in r.medium if x.type == "email")
    assert "***" in f.value
    assert "@company.com" in f.value


# ── JWT ───────────────────────────────────────────────────────────────────────

def test_jwt_valid(scanner):
    # eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9 = {"alg":"HS256","typ":"JWT"}
    token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    r = scanner.scan(f"Authorization: Bearer {token}")
    assert any(f.type in ("jwt_token", "bearer_token") for f in r.critical + r.high)

def test_jwt_invalid_structure_rejected(scanner):
    r = scanner.scan("eyJhbGciOiJub3Rh.broken")
    assert not any(f.type == "jwt_token" for f in r.all)


# ── Private keys ──────────────────────────────────────────────────────────────

def test_rsa_private_key(scanner):
    r = scanner.scan("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----")
    assert any(f.type == "private_key" for f in r.critical)

def test_ssh_private_key(scanner):
    r = scanner.scan("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA=\n-----END OPENSSH PRIVATE KEY-----")
    assert any(f.type == "ssh_private_key" for f in r.critical)

@pytest.mark.parametrize("label, expected_type", [
    ("PRIVATE KEY", "private_key"),
    ("RSA PRIVATE KEY", "private_key"),
    ("EC PRIVATE KEY", "ecdsa_private_key"),
    ("OPENSSH PRIVATE KEY", "ssh_private_key"),
    ("ED25519 PRIVATE KEY", "ed25519_private_key"),
    ("PGP PRIVATE KEY BLOCK", "pgp_private_key"),
])
def test_cli_secrets_only_private_key(tmp_path, label, expected_type):
    key_file = tmp_path / "key.pem"
    payload = "c3ludGhldGljIHRlc3QgZml4dHVyZQ=="
    key_file.write_text(f"-----BEGIN {label}-----\n{payload}\n-----END {label}-----\n")

    result = _run_cli("--secrets-only", str(key_file))
    assert result.returncode == 1
    assert result.stderr == ""
    assert expected_type in {line.split()[0] for line in result.stdout.splitlines() if line.strip()}

    for options in ((), ("--secrets-only",)):
        result = _run_cli(*options, "--json", str(key_file))
        assert result.returncode == 1
        assert result.stderr == ""
        findings = json.loads(result.stdout)["CRITICAL"]
        key_findings = [f for f in findings if f["type"] != "sensitive_keyword"]
        assert len(key_findings) == 1
        types = {f["type"] for f in findings}
        assert expected_type in types
        assert ("ed25519_private_key" in types) == (label == "ED25519 PRIVATE KEY")
        assert all(payload not in f["context"] for f in findings)
        if options:
            assert payload not in result.stdout

@pytest.mark.parametrize("text", [
    "",
    "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----\n-----END RSA PRIVATE KEY-----\n",
    r'{"private_key": "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n"}',
])
def test_cli_secrets_only_ignores_non_private_key_pem(tmp_path, text):
    key_file = tmp_path / "key.pem"
    key_file.write_text(text)

    result = _run_cli("--secrets-only", str(key_file))
    assert result.returncode == 0
    assert result.stdout.strip() == "No findings."
    assert result.stderr == ""

def test_cli_secrets_only_ignores_private_key_regex_source():
    engine = Path(__file__).resolve().parents[1] / "src/dlp_patterns/_engine.py"
    result = _run_cli("--secrets-only", str(engine))
    assert result.returncode == 0
    assert "private_key" not in result.stdout
    assert result.stderr == ""

@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_cli_secrets_only_detects_json_private_key(tmp_path, newline):
    payload = "c3ludGhldGljIHRlc3QgZml4dHVyZQ=="
    key = newline.join(("-----BEGIN PRIVATE KEY-----", payload, "-----END PRIVATE KEY-----", ""))
    credentials = tmp_path / "credentials.json"
    credentials.write_text(json.dumps({"type": "service_account", "private_key": key}))

    result = _run_cli("--secrets-only", str(credentials))
    assert result.returncode == 1
    assert result.stderr == ""

    result = _run_cli("--secrets-only", "--json", str(credentials))
    assert result.returncode == 1
    assert result.stderr == ""
    assert [f["type"] for f in json.loads(result.stdout)["CRITICAL"]] == ["private_key"]
    assert payload not in result.stdout


# ── DB connection strings ─────────────────────────────────────────────────────

def test_postgres_connection_string(scanner):
    r = scanner.scan('DATABASE_URL = "postgresql://admin:s3cr3t@prod-db.internal:5432/mydb"')
    assert any(f.type == "db_connection_string" for f in r.critical)

def test_mongodb_connection_string(scanner):
    r = scanner.scan("uri = mongodb://root:password@mongo:27017/prod")
    assert any(f.type == "db_connection_string" for f in r.critical)


# ── Cloud keys ────────────────────────────────────────────────────────────────

def test_stripe_secret_key(scanner):
    r = scanner.scan("STRIPE_SECRET_KEY=" + "sk_live_" + "abcdefghijklmnopqrstuvwx")
    assert any(f.type == "stripe_secret_key" for f in r.critical)

def test_sendgrid_api_key(scanner):
    # SG. + 22+ chars + . + 43+ chars (pattern requirement)
    seg1 = "xK9mP2nQ4rT6vW8yZeJ3nA"   # 22 chars
    seg2 = "aB3cD5eF7gH9iJ1kL2mN4oP6qR8sT0uV3wX5yZ7bC9D"  # 43 chars
    key = f"SG.{seg1}.{seg2}"
    r = scanner.scan(f"SENDGRID_KEY={key}")
    assert any(f.type == "sendgrid_api_key" for f in r.critical)

def test_google_api_key(scanner):
    # AIza + exactly 35 chars = 39 total
    r = scanner.scan("GOOGLE_KEY=AIzaSyD3Kp9mQr7Wt2Xv5Nb8Hc1Jf4Le6Og0PuQ")
    assert any(f.type == "google_api_key" for f in r.critical)

def test_slack_token(scanner):
    r = scanner.scan("token = " + "xoxb-" + "123456789-abcdefghijklmnop")
    assert any(f.type == "slack_api_token" for f in r.critical)

def test_discord_webhook(scanner):
    url = "https://discord.com/api/webhooks/123456789012345678/" + "a" * 68
    r = scanner.scan(f"webhook = {url}")
    assert any(f.type == "discord_webhook" for f in r.high)

def test_azure_connection_string(scanner):
    cs = "DefaultEndpointsProtocol=https;AccountName=myaccount;AccountKey=" + "A" * 64
    r = scanner.scan(cs)
    assert any(f.type == "azure_connection_string" for f in r.critical)


# ── Healthcare ────────────────────────────────────────────────────────────────

def test_medical_record_number(scanner):
    r = scanner.scan("Patient ID: MRN 123456789")
    assert any(f.type == "medical_record" for f in r.critical)

def test_icd10_requires_context(scanner):
    r_no_ctx = scanner.scan("The code is E11.9")
    r_with_ctx = scanner.scan("Diagnosis ICD-10: E11.9 Type 2 Diabetes")
    # No context → should NOT fire (requires_context_keywords)
    assert not any(f.type == "icd10_code" for f in r_no_ctx.all)
    # With context → should fire
    assert any(f.type == "icd10_code" for f in r_with_ctx.all)


# ── Redaction ─────────────────────────────────────────────────────────────────

def test_redact_credit_card():
    result = dlp_patterns.redact("CC: 4111 1111 1111 1111")
    assert "4111" not in result
    assert "[REDACTED: Credit Card Number]" in result

def test_redact_email():
    result = dlp_patterns.redact("Email alice@corp.com for help")
    assert "alice@corp.com" not in result
    assert "REDACTED" in result

def test_redact_preserves_surrounding_text():
    result = dlp_patterns.redact("Hello, SSN 432-78-9012 is invalid")
    assert result.startswith("Hello, ")
    assert result.endswith(" is invalid")

def test_redact_no_overlap():
    # Multiple patterns in the same text — no doubled replacements
    text = "alice@corp.com CC 4111 1111 1111 1111"
    result = dlp_patterns.redact(text)
    assert result.count("REDACTED") >= 2


# ── Fuzz ──────────────────────────────────────────────────────────────────────

def test_fuzz_without_faker_falls_back():
    # Even without faker installed the function must not raise
    result = dlp_patterns.fuzz("SSN 432-78-9012")
    assert "432-78-9012" not in result

def test_fuzz_with_faker():
    pytest.importorskip("faker")
    original = "alice@corp.com"
    result = dlp_patterns.fuzz(original)
    assert original not in result


# ── Module-level API ──────────────────────────────────────────────────────────

def test_module_scan_returns_scan_result():
    r = dlp_patterns.scan("test@example.com")
    assert isinstance(r, ScanResult)

def test_scan_result_has_findings():
    r = dlp_patterns.scan("4111 1111 1111 1111")
    assert r.has_findings
    assert r.highest_severity == "CRITICAL"

def test_scan_result_empty():
    r = dlp_patterns.scan("The quick brown fox jumps over the lazy dog.")
    assert not r.has_findings
    assert r.highest_severity is None

def test_scan_result_to_dict():
    r = dlp_patterns.scan("4111 1111 1111 1111")
    d = r.to_dict()
    assert "CRITICAL" in d
    assert isinstance(d["CRITICAL"], list)

def test_secrets_only_skips_pii():
    text = "alice@corp.com AKIAIOSFODNN7EXAMPLE"
    r_all     = dlp_patterns.scan(text)
    r_secrets = dlp_patterns.scan(text, secrets_only=True)
    assert any(f.type == "email" for f in r_all.medium)
    assert not any(f.type == "email" for f in r_secrets.all)
    assert any(f.type == "aws_access_key" for f in r_secrets.critical)


# ── Context scoring ───────────────────────────────────────────────────────────

def test_context_score_boosted_near_production_keyword():
    scanner = Scanner()
    text = "production aws_access_key = AKIAIOSFODNN7EXAMPLE"
    r = scanner.scan(text)
    findings = [f for f in r.critical if f.type == "aws_access_key"]
    assert findings
    assert findings[0].context_score > 0.5

def test_context_score_penalised_in_docs():
    scanner = Scanner()
    text = "example placeholder: AKIAIOSFODNN7EXAMPLE (replace with your key)"
    r = scanner.scan(text)
    findings = [f for f in r.critical if f.type == "aws_access_key"]
    if findings:
        assert findings[0].context_score < 0.5


# ── Entropy gating ────────────────────────────────────────────────────────────

def test_low_entropy_secret_rejected():
    # aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa is 40 chars but no entropy
    r = dlp_patterns.scan("key = " + "a" * 40)
    assert not any(f.type == "aws_secret_key" for f in r.all)

def test_version_exported():
    assert dlp_patterns.__version__ == "0.4.2"


# ── CLI: directory scanning ─────────────────────────────────────────────────

def _run_cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "dlp_patterns", *args],
        capture_output=True, text=True,
    )


def test_cli_scans_slash_heavy_text_after_first_missing_prefix(tmp_path, monkeypatch, capsys):
    missing = "some-missing-path"
    segment = "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz/"
    text = f'{missing}/{segment * 1650} AWS_KEY = "AKIAIOSFODNN7EXAMPLE"'
    checked = []
    islink = os.path.islink

    def record_islink(path):
        if os.fspath(path).startswith(missing):
            checked.append(path)
        return islink(path)

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(os.path, "islink", record_islink)
    monkeypatch.setattr(sys, "argv", ["dlp-scan", "--secrets-only", "--json", text])

    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 1

    stdout, stderr = capsys.readouterr()
    assert checked == [missing]
    assert stderr == ""
    assert any(f["type"] == "aws_access_key" for f in json.loads(stdout)["CRITICAL"])


@pytest.mark.parametrize("as_json", [False, True])
@pytest.mark.parametrize("mode", ["text", "file", "directory"])
def test_cli_redacts_matched_secrets(tmp_path, mode, as_json):
    short_secret = "A123456"
    long_secret = "ghp_" + "9aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX"
    text = f'password="{short_secret}"\napi_key="{long_secret}"'
    if mode == "text":
        target = text
    else:
        file = tmp_path / "config.py"
        file.write_text(text)
        target = str(file if mode == "file" else tmp_path)

    result = _run_cli(*(["--json"] if as_json else []), target)

    assert result.returncode == 1
    assert result.stderr == ""
    assert short_secret not in result.stdout
    assert long_secret not in result.stdout
    assert "password_in_code" in result.stdout
    assert "github_token" in result.stdout
    if as_json:
        data = json.loads(result.stdout)
        if mode == "directory":
            data = data["findings_by_file"]["config.py"]
        password = next(f for f in data["HIGH"] if f["type"] == "password_in_code")
        assert password["context"] == 'password="[REDACTED]"\napi_key="[REDACTED]"'
    else:
        assert "value=***" in result.stdout


@pytest.fixture
def symlink_targets(tmp_path):
    target_dir = tmp_path / "target"
    target_dir.mkdir()
    target_file = target_dir / "config.py"
    target_file.write_text("AWS_KEY = AKIAIOSFODNN7EXAMPLE")
    links = tmp_path / "links"
    links.mkdir()
    try:
        (links / "file").symlink_to(target_file)
        (links / "dir").symlink_to(target_dir, target_is_directory=True)
        (links / "dangling").symlink_to(tmp_path / "missing")
    except (NotImplementedError, PermissionError):
        pytest.skip("symlinks unavailable")
    return links


@pytest.mark.parametrize(
    "name", ["file", "dir", "dir/config.py", "dangling", "dir/", "dir/../real"],
)
def test_cli_rejects_symlink_target(symlink_targets, name):
    result = _run_cli("--secrets-only", "--json", f"{symlink_targets}/{name}")

    assert result.returncode == 2
    assert "symbolic links" in result.stderr
    assert result.stdout == ""


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX path resolution")
def test_cli_scans_literal_text_whose_normalized_path_is_a_symlink(symlink_targets):
    name = "file AWS_KEY=AKIAIOSFODNN7EXAMPLE"
    (symlink_targets / name).symlink_to((symlink_targets / "file").resolve())
    path = f"{symlink_targets}/missing/../{name}"

    result = _run_cli("--secrets-only", "--json", path)

    assert result.returncode == 1
    assert result.stderr == ""
    assert any(f["type"] == "aws_access_key" for f in json.loads(result.stdout)["CRITICAL"])


def test_has_symlink_checks_normalized_path_when_original_exists(symlink_targets, monkeypatch):
    path = f"{symlink_targets}/missing/../file"
    exists = os.path.exists
    monkeypatch.setattr(os.path, "exists", lambda candidate: candidate == path or exists(candidate))

    assert _has_symlink(path)


def test_cli_redact_rejects_symlink_target(symlink_targets):
    result = _run_cli("--redact", str(symlink_targets / "file"))

    assert result.returncode == 2
    assert result.stdout == ""


def test_cli_history_rejects_symlink_target(symlink_targets):
    result = _run_cli("--history", str(symlink_targets / "dir"))

    assert result.returncode == 2
    assert "symbolic links" in result.stderr
    assert result.stdout == ""


def test_cli_directory_skips_symlinks(symlink_targets):
    (symlink_targets / "clean.py").write_text('print("hello")')
    result = _run_cli("--secrets-only", "--json", str(symlink_targets))

    assert result.returncode == 0
    data = json.loads(result.stdout)
    assert data["files_scanned"] == 1
    assert data["findings_by_file"] == {}


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() == 0,
    reason="requires POSIX directory permissions as an unprivileged user",
)
def test_cli_scans_through_search_only_parent(tmp_path):
    parent = tmp_path / "search-only"
    directory = parent / "nested"
    directory.mkdir(parents=True)
    file = parent / "direct.py"
    text = 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"'
    file.write_text(text)
    (directory / "config.py").write_text(text)

    mode = parent.stat().st_mode
    parent.chmod(0o111)
    try:
        file_result = _run_cli("--secrets-only", "--json", str(file))
        dir_result = _run_cli("--secrets-only", "--json", str(directory))
    finally:
        parent.chmod(mode)

    assert file_result.returncode == 1, file_result.stderr
    assert any(f["type"] == "aws_access_key" for f in json.loads(file_result.stdout)["CRITICAL"])
    assert dir_result.returncode == 1, dir_result.stderr
    data = json.loads(dir_result.stdout)
    assert data["files_scanned"] == 1
    assert any(f["type"] == "aws_access_key" for f in data["findings_by_file"]["config.py"]["CRITICAL"])


def test_cli_directory_finds_secret_in_nested_file(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "config.py").write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"')
    (tmp_path / "src" / "clean.py").write_text('print("hello")')

    result = _run_cli("--secrets-only", "--json", str(tmp_path))
    data = json.loads(result.stdout)

    assert result.returncode == 1
    assert data["mode"] == "directory"
    assert data["files_scanned"] == 2
    assert data["highest_severity"] == "CRITICAL"
    assert "src/config.py" in data["findings_by_file"]
    assert "src/clean.py" not in data["findings_by_file"]


def test_cli_directory_skips_lockfiles(tmp_path):
    # package-lock.json integrity hashes false-positive against secret
    # regexes (base64-looking strings) — must be skipped, not flagged.
    (tmp_path / "package-lock.json").write_text(
        '{"integrity": "sha512-UrcABB+4bUrFABwbluTIBErXwvbsU/V7TZWfmbgJfbkwiBuziS9gxdODUyuiecfdGQ85jglMW6juS3+z5TsKLw=="}'
    )
    result = _run_cli("--secrets-only", "--json", str(tmp_path))
    data = json.loads(result.stdout)

    assert result.returncode == 0
    assert data["files_scanned"] == 0
    assert data["findings_by_file"] == {}


def test_cli_directory_skips_common_vendor_dirs(tmp_path):
    (tmp_path / "node_modules" / "pkg").mkdir(parents=True)
    (tmp_path / "node_modules" / "pkg" / "index.js").write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"')
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"')

    result = _run_cli("--secrets-only", "--json", str(tmp_path))
    data = json.loads(result.stdout)

    assert result.returncode == 0
    assert data["files_scanned"] == 0


def test_cli_directory_skips_binary_files(tmp_path):
    (tmp_path / "binary.bin").write_bytes(b"\x00\x01\x02AKIAIOSFODNN7EXAMPLE")
    result = _run_cli("--secrets-only", "--json", str(tmp_path))
    data = json.loads(result.stdout)

    assert result.returncode == 0
    assert data["files_scanned"] == 0


def test_cli_directory_clean_exits_zero(tmp_path):
    (tmp_path / "a.py").write_text('print("nothing sensitive")')
    result = _run_cli("--secrets-only", str(tmp_path))
    assert result.returncode == 0
    assert "No findings" in result.stdout


def test_cli_redact_rejects_directory(tmp_path):
    result = _run_cli("--redact", str(tmp_path))
    assert result.returncode == 2


def test_cli_single_file_still_works(tmp_path):
    f = tmp_path / "config.py"
    f.write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"')
    result = _run_cli("--secrets-only", str(f))
    assert result.returncode == 1
    assert "aws_access_key" in result.stdout


@pytest.mark.parametrize("target_mode", ["file", "explicit file", "directory"])
@pytest.mark.parametrize(
    ("has_findings", "threshold", "expected_status"),
    [(False, "0", 0), (True, "0", 1), (True, "1", 0)],
)
def test_cli_text_and_json_exit_parity(tmp_path, target_mode, has_findings, threshold, expected_status):
    file = tmp_path / "fixture.py"
    file.write_text(
        '# example placeholder\nAWS_KEY = "AKIAIOSFODNN7EXAMPLE"  # fake test\n'
        if has_findings else 'print("nothing sensitive")\n'
    )
    target = tmp_path if target_mode == "directory" else file
    file_mode = ["--file"] if target_mode == "explicit file" else []
    args = ["--secrets-only", "--min-confidence", threshold, *file_mode, str(target)]

    text_result = _run_cli(*args)
    json_result = _run_cli("--json", *args)

    assert text_result.returncode == json_result.returncode == expected_status
    assert ("aws_access_key" in text_result.stdout) == has_findings
    data = json.loads(json_result.stdout)
    if target_mode == "directory":
        data = data["findings_by_file"].get(file.name, {})
    assert bool(data.get("CRITICAL")) == has_findings


@pytest.mark.parametrize("target", ["missing", "directory", "omitted"])
def test_cli_file_mode_rejects_non_file_targets(tmp_path, target):
    args = {
        "missing": [str(tmp_path / "missing.txt")],
        "directory": [str(tmp_path)],
        "omitted": [],
    }[target]
    result = _run_cli("--json", "--file", *args)
    assert result.returncode == 2
    assert result.stdout == ""
    assert "--file requires an existing regular file" in result.stderr


# ── bearer_token minimum length ─────────────────────────────────────────────

def test_bearer_token_short_english_phrase_not_flagged(scanner):
    # "Bearer token" (12 chars incl. the word "token") used to slip past
    # entropy gating entirely (full match < _MIN_ENTROPY_LEN) and get
    # reported CRITICAL unconditionally.
    r = scanner.scan("Every request needs a Bearer token in the Authorization header.")
    assert not any(f.type == "bearer_token" for f in r.all)

def test_bearer_token_short_fixture_not_flagged(scanner):
    r = scanner.scan("Authorization: Bearer test-token")
    assert not any(f.type == "bearer_token" for f in r.all)

def test_bearer_token_real_length_still_flagged(scanner):
    # Built via concatenation (not one contiguous literal) so this fixture,
    # designed to score high enough to still trip a --min-confidence gate,
    # doesn't itself trip one when this file gets committed.
    token = "sk_live_" + "9aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX"
    r = scanner.scan("Authorization: Bearer " + token)
    assert any(f.type == "bearer_token" for f in r.critical)


# ── raw/value use the capturing group, not the whole match ──────────────────
# A handful of patterns match a literal label around the secret itself
# ("Bearer ", "TWILIO_AUTH_TOKEN=", "api_key="). Using m.group(0) (the whole
# match, label included) as the value meant --verify would send the label
# text to the provider along with the real secret, and the masked `value`
# shown to users was junk like "Bearer...***" instead of a piece of the
# actual token.

def test_bearer_token_value_excludes_the_label(scanner):
    token = "sk_live_" + "9aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX"
    r = scanner.scan("Authorization: Bearer " + token, secrets_only=True)
    f = next(x for x in r.critical if x.type == "bearer_token")
    assert f.raw == token
    assert not f.raw.startswith("Bearer")
    assert not f.value.startswith("Bearer")

def test_twilio_auth_token_value_excludes_the_label(scanner):
    token = "0123456789abcdef0123456789abcdef"
    r = scanner.scan(f"TWILIO_AUTH_TOKEN={token}", secrets_only=True)
    f = next(x for x in r.critical if x.type == "twilio_auth_token")
    assert f.raw == token
    assert "TWILIO_AUTH_TOKEN" not in f.raw

def test_generic_api_key_value_excludes_the_label(scanner):
    value = "9aB3cD4eF5gH6iJ7kL8mN9oP0" + "qR1sT2uV3wXyZ01"
    r = scanner.scan(f'api_key = "{value}"', secrets_only=True)
    f = next(x for x in r.critical if x.type == "generic_api_key")
    assert f.raw == value

def test_aws_access_key_raw_unaffected_by_group_fix(scanner):
    # Sanity check the fix is a no-op for patterns with no separate label —
    # group(1) and group(0) were already identical there. Built via
    # concatenation so this doesn't itself trip a --min-confidence-gated
    # commit of this file.
    key = "AKIA" + "IOSFODNN7EXAMPLE"
    r = scanner.scan(key, secrets_only=True)
    f = next(x for x in r.critical if x.type == "aws_access_key")
    assert f.raw == key


# ── sensitive_keyword skipped in secrets_only mode ──────────────────────────

def test_sensitive_keyword_skipped_in_secrets_only_mode():
    # secrets_only means "just check for credential values" — bare English
    # words like "token"/"secret"/"password" (and CRITICAL ones like
    # "private key"/"root password") aren't credential values, they're
    # compliance-document vocabulary, and are noise on any auth codebase.
    text = "This module handles password and token authorization for the private API."
    r_secrets = dlp_patterns.scan(text, secrets_only=True)
    r_full = dlp_patterns.scan(text, secrets_only=False)
    assert not any(f.type == "sensitive_keyword" for f in r_secrets.all)
    assert any(f.type == "sensitive_keyword" for f in r_full.all)


# ── CLI: --min-confidence gates the exit code on context_score ─────────────

@pytest.mark.parametrize("threshold", ["nan", "inf", "-inf", "-0.1", "1.5", "invalid"])
def test_min_confidence_rejects_invalid_thresholds(threshold):
    result = _run_cli("--json", f"--min-confidence={threshold}", "harmless text")
    assert result.returncode == 2
    assert result.stdout == ""
    assert "--min-confidence: must be a number between 0.0 and 1.0" in result.stderr


def test_min_confidence_default_matches_old_any_critical_behavior(tmp_path):
    f = tmp_path / "config.py"
    f.write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"')
    result = _run_cli("--secrets-only", str(f))
    assert result.returncode == 1  # unchanged from before --min-confidence existed

def test_min_confidence_suppresses_low_score_exit_code(tmp_path):
    f = tmp_path / "test_fixtures.py"
    f.write_text('# example placeholder for tests, not a real key\nAWS_KEY = "AKIAIOSFODNN7EXAMPLE"  # fake test fixture\n')
    default_result = _run_cli("--secrets-only", str(f))
    gated_result = _run_cli("--secrets-only", "--min-confidence", "0.6", str(f))
    assert default_result.returncode == 1
    assert gated_result.returncode == 0
    assert "aws_access_key" in gated_result.stdout  # still reported, just doesn't fail the exit code

def test_min_confidence_still_blocks_high_score(tmp_path):
    # Same reasoning as test_bearer_token_real_length_still_flagged above:
    # built via concatenation so this deliberately-high-scoring fixture
    # doesn't itself trip a --min-confidence-gated commit of this file.
    key = "AKIA" + "IOSFODNN7EXAMPLE"
    f = tmp_path / "prod_config.py"
    f.write_text('production aws_access_key = "' + key + '"  # real deploy secret\n')
    result = _run_cli("--secrets-only", "--min-confidence", "0.5", str(f))
    assert result.returncode == 1

def test_min_confidence_directory_mode(tmp_path):
    (tmp_path / "fixture.py").write_text('# example placeholder\nAWS_KEY = "AKIAIOSFODNN7EXAMPLE"  # fake test\n')
    gated_result = _run_cli("--secrets-only", "--min-confidence", "0.9", str(tmp_path))
    assert gated_result.returncode == 0

def test_min_confidence_history_mode(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    env = {**os.environ, "GIT_AUTHOR_NAME": "T", "GIT_AUTHOR_EMAIL": "t@example.com",
           "GIT_COMMITTER_NAME": "T", "GIT_COMMITTER_EMAIL": "t@example.com"}
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, env=env, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, env=env, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=repo, env=env, check=True)
    (repo / "fixture.py").write_text('# example placeholder for a fake test key\nAWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
    subprocess.run(["git", "add", "."], cwd=repo, env=env, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "add example fixture"], cwd=repo, env=env, check=True)

    default_result = _run_cli("--history", str(repo))
    gated_result = _run_cli("--history", "--min-confidence", "0.9", str(repo))
    assert default_result.returncode == 1
    assert gated_result.returncode == 0


# ── aws_secret_key / cloudflare FP reduction (MCP pilot, Nov 2026) ─────────────

def _secret_types(scanner, text):
    r = scanner.scan(text, secrets_only=True)
    return {f.type for f in r.critical + r.high}

def test_aws_secret_key_requires_aws_context(scanner):
    # A bare 40-char git SHA / base64 blob with no AWS context must NOT flag:
    # this one rule produced ~99% of all hits (28,120/28,417) on the public
    # MCP-server pilot, almost all false positives.
    assert "aws_secret_key" not in _secret_types(
        scanner, "checksum = Zm9vYmFyMTIzNDU2Nzg5MGFiY2RlZmdoaWprbG0=")
    assert "aws_secret_key" not in _secret_types(
        scanner, "source_ref: 1a2b3c4d5e6f7890abcdef1234567890abcdef12")

def test_aws_secret_key_ignores_pre_commit_git_sha(tmp_path):
    config = tmp_path / ".pre-commit-config.yaml"
    config.write_text(
        "repos:\n"
        "  - repo: https://github.com/awslabs/git-secrets\n"
        "    rev: 1a2b3c4d5e6f7890abcdef1234567890abcdef12\n"
    )

    result = _run_cli("--secrets-only", str(config))
    assert result.returncode == 0
    assert result.stdout.strip() == "No findings."
    assert result.stderr == ""

def test_aws_secret_key_still_flags_labelled_pair(scanner):
    t = ("aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
         "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
    types = _secret_types(scanner, t)
    assert "aws_access_key" in types and "aws_secret_key" in types

def test_aws_secret_key_still_flags_alphanumeric_value(scanner):
    assert "aws_secret_key" in _secret_types(
        scanner, "aws_secret_access_key = G7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5bC7dE9fG1hJ")

@pytest.mark.parametrize("assignment", [
    'aws_secret_access_key = "{}"',
    '{{"Credentials": {{"SecretAccessKey": "{}"}}}}',
    '{{"awsSecretAccessKey": "{}"}}',
])
def test_aws_secret_key_still_flags_explicitly_labelled_hex_value(scanner, assignment):
    value = "1a2b3c4d5e6f7890abcdef1234567890abcdef12"
    assert "aws_secret_key" in _secret_types(scanner, assignment.format(value))

def test_cloudflare_rejects_hex_git_sha(scanner):
    # 40-char all-hex is a git SHA / SHA-1 digest, not a CF token, even when
    # "cloudflare" appears nearby (e.g. a Workers deploy workflow).
    assert "cloudflare_api_token" not in _secret_types(
        scanner, "deploy to cloudflare workers\nref: 1a2b3c4d5e6f7890abcdef1234567890abcdef12")

def test_cloudflare_still_flags_real_token(scanner):
    # A genuine mixed-case 40-char token with context must still flag.
    assert "cloudflare_api_token" in _secret_types(
        scanner, "cloudflare x-auth-key: aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5bC7d")


# ── Anthropic / Baseten ───────────────────────────────────────────────────────

# Synthetic values, assembled at runtime so push protection does not flag them.
_BODY = "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5bC7d"
_LONG_BODY = _BODY + "_-" + _BODY[::-1] + "8fKq2ZxAA"
_BASETEN = "Qx7mK2pL" + "." + _BODY[:32]


@pytest.mark.parametrize("finding_type,text", [
    ("anthropic_api_key", "ANTHROPIC_API_KEY=sk-ant-" + "api03-" + _LONG_BODY),
    ("anthropic_api_key", '{"key": "sk-ant-' + "admin01-" + _LONG_BODY + '"}'),
    ("anthropic_api_key", "sk-ant-" + "api03-" + _LONG_BODY + "-"),
    ("anthropic_oauth_token", "CLAUDE_CODE_OAUTH_TOKEN=sk-ant-" + "oat01-" + _LONG_BODY),
    ("anthropic_oauth_token", '"refreshToken": "sk-ant-' + "ort01-" + _LONG_BODY + '"'),
    ("anthropic_oauth_client_secret", "ANTHROPIC_CLIENT_SECRET=" + _BODY),
    ("anthropic_oauth_client_secret",
     'url = "https://platform.claude.com"\n{"client_secret": "' + _BODY + '"}'),
    ("baseten_api_key", "Authorization: Bearer b10_" + _BASETEN),
    ("baseten_legacy_api_key", "BASETEN_API_KEY=" + _BASETEN),
])
def test_anthropic_and_baseten_detected(scanner, finding_type, text):
    r = scanner.scan(text, secrets_only=True)
    assert finding_type in {f.type for f in r.critical}
    assert _BODY[:32] not in scanner.redact(text)


@pytest.mark.parametrize("text", [
    "sk-ant-api03-...",
    "ANTHROPIC_API_KEY=sk-ant-" + "api03-" + "x" * 95,
    "sk-ant-" + "api03-" + _BODY,  # truncated
    "CLAUDE_CODE_OAUTH_TOKEN=sk-ant-" + "oat01-" + "x" * 95,
    "task-ant-" + "oat01-" + _LONG_BODY,
    "client_secret=" + _BODY,  # no Anthropic context
    'anthropic client_secret = os.environ["ANTHROPIC_CLIENT_SECRET"]',
    "anthropic clientSecret: process.env.ANTHROPIC_CLIENT_SECRET",
    "anthropic clientSecret: process.env.ANTHROPIC_CLIENT_SECRET_V2",
    "ANTHROPIC_CLIENT_SECRET=your-anthropic-client-secret",
    "ANTHROPIC_CLIENT_SECRET=" + "a1" * 20,
    "model: claude\nclient_secret=" + "x" * 10000,
    "b10_" + "xxxxxxxx." + "x" * 32,
    "b10_" + _BASETEN[:-1],
    "checksum: " + _BASETEN,  # legacy shape without Baseten context
    "baseten model weights: model_v1.safetensors",
    "baseten bundle: " + _BASETEN + ".js",
    "baseten " + _BASETEN + "Z",
])
def test_anthropic_and_baseten_false_positives(scanner, text):
    types = {f.type for f in scanner.scan(text, secrets_only=True).all}
    assert not {t for t in types if t.startswith(("anthropic_", "baseten_"))}
