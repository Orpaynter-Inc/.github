"""OrPaynter, Inc. central read-only repo guard.

Reads git blobs strictly as raw bytes via `git cat-file --batch`.
Never executes repository code, never pushes to git, and never rewrites history.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys

# Invisible Unicode variation selectors (U+FE00..FE0F and U+E0100..E01EF) in runs >= 20
INVISIBLE = re.compile(rb'(?:\xEF\xB8[\x80-\x8F]|\xF3\xA0[\x84-\x87][\x80-\xBF]){20,}')

# Markers split into pieces so guard.py never flags itself
LOADER = re.compile(
    b'lzcdrtf' b'xyqiplpd|'
    b'wogyjaa' b'ijwqbpxe|'
    b'aqgqzxk' b'fjzbdnhz|'
    b'ycqljtc' b'xxkyiplo|'
    b'0x[eE]0100' rb'\s*\+\s*16\b'
)

PY_HIDDEN = re.compile(
    rb'exec\s*\(\s*(?:compile\s*\(\s*[A-Za-z_]\w*\s*,\s*[\'"]<>|'
    rb'(?:zlib|base64|marshal|lzma|bz2)\.|'
    rb'__import__\s*\(\s*[\'"](?:zlib|base64|marshal))'
)

RAT = (
    b'start_' b'socks',
    b'Download' b'Manager',
    b'nodejs.org/download/release',
    b'bootstrap',
)

CODE_EXTENSIONS = (
    '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx',
    '.py', '.pyw', '.sh', '.ps1', '.bat', '.cmd',
    '.vue', '.php', '.rb', '.html', '.yml', '.yaml',
)

ALLOWLIST_PATHS = (
    '.github/security-allowlist.txt',
    '.github/repo-guard/allow.txt',
)


def git(repo_dir: str, *args: str, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ['git', '-C', repo_dir, *args],
        capture_output=True,
        check=check,
    )


def reasons(path: str, data: bytes) -> list[str]:
    out: list[str] = []
    if INVISIBLE.search(data):
        out.append('invisible hidden code')
    if path.lower().endswith(CODE_EXTENSIONS):
        if LOADER.search(data):
            out.append('known malware loader')
        elif PY_HIDDEN.search(data) and 'site-packages/' not in path and 'node_modules/' not in path:
            out.append('scrambled code that runs itself')
        if all(marker in data for marker in RAT):
            out.append('remote-control malware')
    return out


def parse_allowlist(raw_text: str) -> set[str]:
    allowed_hashes: set[str] = set()
    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        token = stripped.split()[0].lower()
        if re.fullmatch(r'[0-9a-f]{64}', token):
            allowed_hashes.add(token)
    return allowed_hashes


def load_allowlist(repo_dir: str, trusted_ref: str | None) -> set[str]:
    if not trusted_ref:
        return set()
    hashes: set[str] = set()
    for rel_path in ALLOWLIST_PATHS:
        res = git(repo_dir, 'show', f'{trusted_ref}:{rel_path}', check=False)
        if res.returncode == 0 and res.stdout:
            hashes |= parse_allowlist(res.stdout.decode('utf-8', 'replace'))
    return hashes


def scan_commit(repo_dir: str, commit: str, allow: set[str]) -> tuple[list[tuple[str, list[str], str]], int]:
    found: list[tuple[str, list[str], str]] = []
    count = 0
    ls_res = git(repo_dir, 'ls-tree', '-r', '-z', commit)
    proc = subprocess.Popen(
        ['git', '-C', repo_dir, 'cat-file', '--batch'],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    assert proc.stdin is not None and proc.stdout is not None
    try:
        for entry in ls_res.stdout.split(b'\0'):
            if not entry:
                continue
            meta, name = entry.split(b'\t', 1)
            parts = meta.split()
            if len(parts) < 3 or parts[1] != b'blob':
                continue
            proc.stdin.write(parts[2] + b'\n')
            proc.stdin.flush()
            header = proc.stdout.readline().split()
            size = int(header[2])
            data = proc.stdout.read(size)
            proc.stdout.read(1)  # trailing newline
            count += 1
            path = name.decode('utf-8', 'replace')
            why = reasons(path, data)
            if why:
                digest = hashlib.sha256(data).hexdigest()
                if digest not in allow:
                    found.append((path, why, digest))
    finally:
        proc.stdin.close()
        proc.stdout.close()
        proc.wait()
    return found, count


def write_step_summary(text: str) -> None:
    summary_path = os.environ.get('GITHUB_STEP_SUMMARY')
    if not summary_path:
        return
    try:
        with open(summary_path, 'a', encoding='utf-8') as fh:
            fh.write(text + '\n')
    except OSError:
        pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='OrPaynter read-only raw-byte repository malware scanner')
    parser.add_argument('--repo-dir', default='.', help='Path to target git repository')
    parser.add_argument('--commit', default='HEAD', help='Git commit/ref to scan')
    parser.add_argument(
        '--allowlist-ref',
        default=None,
        help='Trusted git ref (e.g. origin/main) from which to read SHA-256 allowlists',
    )
    args = parser.parse_args(argv)

    allow = load_allowlist(args.repo_dir, args.allowlist_ref)
    found, count = scan_commit(args.repo_dir, args.commit, allow)

    if not found:
        msg = f'Security Guard passed (read-only): checked {count} tracked blobs at `{args.commit}` — 0 malware findings.'
        print(msg)
        write_step_summary(f'### OrPaynter Security Guard\n\n{msg}')
        return 0

    lines = '\n'.join(f'- `{path}`: {", ".join(why)} (`{digest}`)' for path, why, digest in found[:50])
    msg = (
        f'SECURITY GUARD BLOCKED (read-only — no branch history modified): '
        f'{len(found)} finding(s) across {count} blobs at `{args.commit}`.\n{lines}'
    )
    print(msg, file=sys.stderr)
    write_step_summary(f'### OrPaynter Security Guard — Blocked\n\n{msg}')
    return 1


if __name__ == '__main__':
    sys.exit(main())
