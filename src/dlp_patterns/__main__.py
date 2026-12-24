"""
CLI entry point — dlp-scan

Usage:
    dlp-scan "text to scan"
    echo "my text" | dlp-scan
    dlp-scan --secrets-only path/to/file.py
    dlp-scan --secrets-only path/to/directory
    dlp-scan --redact path/to/document.txt
    dlp-scan --history path/to/repo
    dlp-scan --verify --secrets-only path/to/file.py
"""
from __future__ import annotations

import argparse
import errno
import io
import json
import os
import re
import stat
import sys
from pathlib import Path

from dlp_patterns import scan, redact, __version__
from dlp_patterns._verify import verify_findings
from dlp_patterns._pairing import pair_and_verify

# Auto-generated files that are never a realistic place for a real leaked
# credential, but routinely false-positive against secret regexes (e.g. AWS
# secret keys matching base64 integrity hashes) — always skipped in
# directory mode.
_SKIP_FILENAMES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json",
    "Cargo.lock", "poetry.lock", "Pipfile.lock", "go.sum", "composer.lock",
}
_SKIP_DIRNAMES = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build",
    ".mypy_cache", ".pytest_cache", ".tox",
}
_FD_WALK = (
    hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")
    and os.open in os.supports_dir_fd and hasattr(os, "fwalk")
)


def _parse_min_confidence(value: str) -> float:
    try:
        threshold = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a number between 0.0 and 1.0") from None
    if not 0.0 <= threshold <= 1.0:
        raise argparse.ArgumentTypeError("must be a number between 0.0 and 1.0")
    return threshold


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="dlp-scan",
        description="Scan text for PII, secrets, and sensitive data.",
    )
    parser.add_argument("input", nargs="?", help="Text, file path, or directory path to scan (reads stdin if omitted)")
    parser.add_argument("--secrets-only", action="store_true", help="Only scan for API keys / secrets")
    parser.add_argument("--redact", action="store_true", dest="do_redact", help="Print redacted text instead of findings")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output findings as JSON")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("-f", "--file", action="store_true", help="Require input to be an existing regular file")
    mode.add_argument("--history", action="store_true",
                      help="Scan full git history (all commits, all branches) instead of the working tree — "
                           "finds secrets that were committed and later removed. 'input' is a path to/inside a git repo (default: .)")
    parser.add_argument("--max-commits", type=int, default=None, help="With --history, only scan the N most recent commits")
    parser.add_argument("--include-merges", action="store_true", help="With --history, include merge commits (excluded by default)")
    parser.add_argument("--full-scan", action="store_true",
                         help="With --history, also scan for PII, not just secrets (off by default — PII noise across full history is high)")
    parser.add_argument("--verify", action="store_true",
                         help="Attempt live verification of found secrets against their provider's API (opt-in — makes real "
                              "network requests; see README for exactly what this does and doesn't send). AWS access/secret "
                              "keys and Twilio SID/auth-tokens found near each other are paired and verified together.")
    parser.add_argument("--verify-timeout", type=float, default=4.0, help="Per-secret network timeout in seconds for --verify (default: 4.0)")
    parser.add_argument("--min-confidence", type=_parse_min_confidence, default=0.0, dest="min_confidence",
                         help="Only fail the exit code for CRITICAL findings whose context_score is >= this value "
                              "(0.0-1.0, default: 0.0 — any CRITICAL fails, same as before this flag existed). "
                              "Findings are still reported regardless; this only changes what the exit code reacts "
                              "to. Per the dlp-triage rule of thumb: context_score > 0.6 is high-confidence real, "
                              "< 0.3 usually means a doc/test fixture (nearby 'example'/'test'/'placeholder').")
    parser.add_argument("--version", action="version", version=f"dlp-patterns {__version__}")
    args = parser.parse_args()

    if args.input and _has_symlink(args.input):
        parser.exit(2, "error: symbolic links are not supported as scan targets\n")

    if args.history:
        _scan_history(args.input or ".", args)
        return

    if not args.file and args.input and os.path.isdir(args.input):
        if args.do_redact:
            print("--redact is not supported in directory mode; run it against individual files.", file=sys.stderr)
            sys.exit(2)
        try:
            _scan_directory(args.input, args)
        except OSError:
            parser.exit(2, "error: cannot open scan directory\n")
        return

    # Read input
    if args.input and os.path.isfile(args.input):
        try:
            with _open_scan_file(args.input) as fh:
                with io.TextIOWrapper(fh, encoding="utf-8", errors="replace") as text_file:
                    text = text_file.read()
        except OSError:
            parser.exit(2, "error: cannot read scan file\n")
    elif args.file:
        parser.error("--file requires an existing regular file")
    elif args.input:
        text = args.input
    else:
        text = sys.stdin.read()

    if args.do_redact:
        print(redact(text))
        return

    result = scan(text, secrets_only=args.secrets_only)

    if args.verify:
        # Pair AWS access/secret keys and Twilio SID/auth-tokens first — safe
        # here because every finding in result.all comes from the same text.
        pair_and_verify(result.all, timeout=args.verify_timeout)
        _verify_cli(result.all, args)

    if args.as_json:
        print(json.dumps(result.to_dict(), indent=2))
    elif not result.has_findings:
        print("No findings.")
    else:
        _print_findings(result)
        total = len(result.all)
        print(f"\n{total} finding(s) in {result.elapsed_ms:.1f}ms")

    sys.exit(1 if _has_blocking_critical(result.critical, args.min_confidence) else 0)


def _has_blocking_critical(findings, min_confidence: float) -> bool:
    """
    Whether *findings* contains a CRITICAL whose context_score clears
    min_confidence — the actual exit-code decision, everywhere the CLI can
    fail a build. Ungated severity-only blocking was the CLI's biggest gap:
    the engine already computes context_score specifically to separate real
    secrets from doc/test fixtures (see the dlp-triage skill this same
    ecosystem ships), but the CLI threw it away and blocked on severity
    alone. Default min_confidence=0.0 keeps that old behavior unless a
    caller opts into a threshold via --min-confidence (context_score is
    always in [0, 1], so >= 0.0 matches every CRITICAL).
    """
    return any(f.severity == "CRITICAL" and f.context_score >= min_confidence for f in findings)


_VERIFY_WARNED = False


def _verify_cli(findings: list, args: argparse.Namespace) -> None:
    """Shared --verify entry point for text/file, directory, and history modes."""
    global _VERIFY_WARNED
    if not _VERIFY_WARNED:
        print(
            "warning: --verify makes a live, read-only API call per secret to its own "
            "provider (GitHub, Slack, Stripe, AWS STS, Twilio, ...) to confirm whether it's "
            "still active. Only requests that credential's own provider would normally "
            "receive are sent — see the dlp-patterns README for the exact list of what's "
            "checked and how.",
            file=sys.stderr,
        )
        _VERIFY_WARNED = True
    verify_findings(findings, timeout=args.verify_timeout)


def _has_symlink_raw(path: str) -> bool:
    drive, _ = os.path.splitdrive(path)
    separators = os.sep + (os.altsep or "")
    component = re.compile(rf"[^{re.escape(separators)}]+")
    end = len(drive)
    while end < len(path) and path[end] in separators:
        end += 1

    while True:
        if end:
            prefix = path[:end]
            if os.path.islink(prefix):
                return True
            if not os.path.lexists(prefix):
                return False
        match = component.search(path, end)
        if match is None:
            return False
        end = match.end()


def _has_symlink(path: str) -> bool:
    if "\x00" in path:
        return False
    if _has_symlink_raw(path):
        return True
    if not (os.path.exists(path) or os.path.lexists(path)):
        return False
    normalized = os.path.normpath(path)
    return normalized != path and _has_symlink_raw(normalized)


def _open_path_nofollow(path: str, flags: int) -> int:
    target = Path(path)
    parts = target.parts[1:] if target.anchor else target.parts
    directory_flags = (
        getattr(os, "O_PATH", getattr(os, "O_SEARCH", os.O_RDONLY))
        | os.O_DIRECTORY | os.O_NOFOLLOW
    )
    fd = os.open(target.anchor or ".", directory_flags)
    try:
        for part in parts[:-1]:
            next_fd = os.open(part, directory_flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return os.open(parts[-1] if parts else ".", flags | os.O_NOFOLLOW, dir_fd=fd)
    finally:
        os.close(fd)


def _open_scan_file(path: str, dir_fd: int | None = None):
    def opener(filename, flags):
        flags |= getattr(os, "O_NONBLOCK", 0)
        if dir_fd is not None:
            fd = os.open(filename, flags | os.O_NOFOLLOW, dir_fd=dir_fd)
        elif _FD_WALK:
            fd = _open_path_nofollow(filename, flags)
        else:
            if _has_symlink(filename):
                raise OSError(errno.ELOOP, "symbolic link")
            fd = os.open(filename, flags | getattr(os, "O_NOFOLLOW", 0))
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError(errno.EINVAL, "not a regular file")
            return fd
        except BaseException:
            os.close(fd)
            raise

    return open(path, "rb", opener=opener)


def _iter_scan_directories(root: str):
    if _FD_WALK:
        fd = _open_path_nofollow(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for path, dirs, files, dir_fd in os.fwalk(".", dir_fd=fd, follow_symlinks=False):
                yield path, dirs, files, dir_fd
        finally:
            os.close(fd)
    elif not _has_symlink(root):
        for path, dirs, files in os.walk(root, followlinks=False):
            dirs[:] = [name for name in dirs if not os.path.islink(os.path.join(path, name))]
            yield os.path.relpath(path, root), dirs, files, None


def _iter_scannable_files(root: str):
    for path, dirs, files, dir_fd in _iter_scan_directories(root):
        dirs[:] = [name for name in dirs if name not in _SKIP_DIRNAMES]
        for name in files:
            if name in _SKIP_FILENAMES:
                continue
            rel = os.path.normpath(os.path.join(path, name))
            try:
                with _open_scan_file(name if dir_fd is not None else os.path.join(root, rel), dir_fd) as fh:
                    chunk = fh.read(8192)
                    if b"\x00" in chunk:
                        continue
                    fh.seek(0)
                    with io.TextIOWrapper(fh, encoding="utf-8", errors="replace") as text_file:
                        content = text_file.read()
            except OSError:
                continue
            yield rel, content


def _scan_directory(root: str, args: argparse.Namespace) -> None:
    results_by_file: "dict[str, object]" = {}
    files_scanned = 0
    total_elapsed = 0.0
    highest_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    highest_severity = None
    has_blocking = False

    for rel, text in _iter_scannable_files(root):
        files_scanned += 1
        result = scan(text, secrets_only=args.secrets_only)
        total_elapsed += result.elapsed_ms

        if result.has_findings:
            results_by_file[rel] = result
            sev = result.highest_severity
            if sev and (highest_severity is None or highest_rank[sev] < highest_rank[highest_severity]):
                highest_severity = sev
            if _has_blocking_critical(result.critical, args.min_confidence):
                has_blocking = True

            if args.verify:
                # Pairing must run per-file, not on a pooled cross-file list:
                # Finding.position offsets are only comparable within the
                # same source text, and pairing an access key from one file
                # with an unrelated secret key from another would be
                # silently wrong. The plain per-value verify pass below is
                # still pooled across all files for network-call dedup.
                pair_and_verify(result.all, timeout=args.verify_timeout)

    if args.verify and results_by_file:
        # One pooled verify pass across every file for everything pairing
        # didn't already resolve — an identical secret repeated across many
        # files is checked against its provider once, not once per file.
        all_findings = [f for result in results_by_file.values() for f in result.all]
        _verify_cli(all_findings, args)

    findings_by_file = {rel: result.to_dict() for rel, result in results_by_file.items()}

    if args.as_json:
        print(json.dumps({
            "mode": "directory",
            "path": root,
            "files_scanned": files_scanned,
            "files_with_findings": len(findings_by_file),
            "highest_severity": highest_severity,
            "findings_by_file": findings_by_file,
            "elapsed_ms": total_elapsed,
        }, indent=2))
    else:
        if not findings_by_file:
            print(f"No findings. ({files_scanned} file(s) scanned)")
        else:
            for rel, file_result in findings_by_file.items():
                print(f"\n=== {rel} ===")
                for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
                    for f in file_result.get(sev, []):
                        print(f"  {f['type']:<30} {f['description']}")
                        print(f"  {'':30} value={f['value']}  pos={f['position']}")
                        _print_verification_line(f.get("verification"))
            total = sum(len(v) for r in findings_by_file.values() for v in r.values() if isinstance(v, list))
            print(f"\n{total} finding(s) across {len(findings_by_file)} file(s) ({files_scanned} scanned) in {total_elapsed:.1f}ms")

    sys.exit(1 if has_blocking else 0)


def _print_findings(result) -> None:
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        findings = getattr(result, sev.lower())
        if not findings:
            continue
        print(f"\n[{sev}]")
        for f in findings:
            print(f"  {f.type:<30} {f.description}")
            print(f"  {'':30} value={f.value}  pos={f.position}")
            if f.verification is not None:
                v = f.verification
                print(f"  {'':30} verify={v.status.upper()} ({v.detail})")


def _print_verification_line(v: "dict | None") -> None:
    if v is not None:
        print(f"  {'':30} verify={v['status'].upper()} ({v['detail']})")


def _scan_history(repo_path: str, args: argparse.Namespace) -> None:
    from dlp_patterns._history import scan_git_history, NotAGitRepoError, GitNotFoundError

    if args.do_redact:
        print("--redact is not supported with --history; run it against individual files.", file=sys.stderr)
        sys.exit(2)

    try:
        result = scan_git_history(
            repo_path,
            secrets_only=not args.full_scan,
            max_commits=args.max_commits,
            include_merges=args.include_merges,
        )
    except (NotAGitRepoError, GitNotFoundError) as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(2)
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(2)

    if args.verify and result.has_findings:
        # Pairing must run per (commit, file), not on the flat cross-commit
        # list result.findings is — same reasoning as directory mode above:
        # Finding.position is only comparable within one source text (here,
        # one commit's diff of one file), so pairing across that boundary
        # risks matching an access key from one commit to an unrelated
        # secret key from another.
        by_scope: "dict[tuple[str, str], list]" = {}
        for hf in result.findings:
            by_scope.setdefault((hf.commit, hf.file), []).append(hf.finding)
        for scope_findings in by_scope.values():
            pair_and_verify(scope_findings, timeout=args.verify_timeout)

        _verify_cli([hf.finding for hf in result.findings], args)

    has_blocking = _has_blocking_critical((hf.finding for hf in result.findings), args.min_confidence)

    if args.as_json:
        print(json.dumps(result.to_dict(), indent=2))
        sys.exit(1 if has_blocking else 0)

    if not result.has_findings:
        print(f"No findings across history. ({result.commits_scanned} commit(s) scanned)")
        sys.exit(0)

    for hf in result.findings:
        f = hf.finding
        print(f"\n[{f.severity}] {f.type} — {hf.file}")
        print(f"  commit {hf.short_commit}  {hf.author}  {hf.date}")
        print(f"  {hf.subject!r}")
        print(f"  value={f.value}  pos={f.position}")
        if f.verification is not None:
            v = f.verification
            print(f"  verify={v.status.upper()} ({v.detail})")

    print(f"\n{len(result.findings)} finding(s) across {result.commits_scanned} commit(s) in {result.elapsed_ms:.1f}ms")
    sys.exit(1 if has_blocking else 0)


if __name__ == "__main__":
    main()
