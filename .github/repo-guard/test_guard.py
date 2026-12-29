"""Unit tests for OrPaynter, Inc. central read-only guard.py."""

from __future__ import annotations

import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path

import guard


def init_temp_repo(root: Path) -> None:
    subprocess.run(['git', '-C', str(root), 'init', '-q'], check=True)
    subprocess.run(['git', '-C', str(root), 'config', 'user.email', 'test@orpaynter.com'], check=True)
    subprocess.run(['git', '-C', str(root), 'config', 'user.name', 'OrPaynter CI'], check=True)


def commit_file(root: Path, rel_path: str, data: bytes, msg: str = 'add fixture') -> str:
    target = root / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    subprocess.run(['git', '-C', str(root), 'add', rel_path], check=True)
    subprocess.run(['git', '-C', str(root), 'commit', '-q', '-m', msg], check=True)
    res = subprocess.run(
        ['git', '-C', str(root), 'rev-parse', 'HEAD'],
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


class GuardTests(unittest.TestCase):
    def test_clean_repo_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            init_temp_repo(root)
            sha = commit_file(root, 'src/app.ts', b'export const brand = "OrPaynter, Inc.";\n')
            self.assertEqual(guard.main(['--repo-dir', str(root), '--commit', sha]), 0)

    def test_catches_synthetic_invisible_unicode_variation_selectors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            init_temp_repo(root)
            # 25 consecutive UTF-8 encodings of U+FE00 (0xEF 0xB8 0x80)
            payload = b'const x = "' + (bytes([0xEF, 0xB8, 0x80]) * 25) + b'";\n'
            sha = commit_file(root, 'src/injected.ts', payload)
            found, count = guard.scan_commit(str(root), sha, set())
            self.assertEqual(count, 1)
            self.assertEqual(len(found), 1)
            self.assertIn('invisible hidden code', found[0][1])
            self.assertEqual(guard.main(['--repo-dir', str(root), '--commit', sha]), 1)

    def test_catches_synthetic_exec_base64_python(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            init_temp_repo(root)
            payload = b'import base64\n' + b'exec' + b'(base64.' + b'b64decode("cHJpbnQoMSk="))\n'
            sha = commit_file(root, 'scripts/loader.py', payload)
            found, _ = guard.scan_commit(str(root), sha, set())
            self.assertEqual(len(found), 1)
            self.assertIn('scrambled code that runs itself', found[0][1])
            self.assertEqual(guard.main(['--repo-dir', str(root), '--commit', sha]), 1)

    def test_catches_synthetic_loader_and_rat_markers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            init_temp_repo(root)
            loader_payload = b'const fn = ' + b'0xE0100' + b' + 16;\n'
            rat_payload = (
                b'// start_' + b'socks Download' + b'Manager '
                + b'nodejs.org/' + b'download/release ' + b'bootstrap\n'
            )
            commit_file(root, 'a.js', loader_payload, 'loader')
            sha = commit_file(root, 'b.js', rat_payload, 'rat')
            found, _ = guard.scan_commit(str(root), sha, set())
            by_path = {p: w for p, w, _ in found}
            self.assertIn('known malware loader', by_path['a.js'])
            self.assertIn('remote-control malware', by_path['b.js'])

    def test_sha256_allowlist_from_trusted_ref_exempts_exact_hash_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            init_temp_repo(root)
            payload = b'import base64\n' + b'exec' + b'(base64.' + b'b64decode("cHJpbnQoMSk="))\n'
            digest = hashlib.sha256(payload).hexdigest()
            trusted_sha = commit_file(
                root,
                '.github/security-allowlist.txt',
                f'# Approved test fixture\n{digest} scripts/approved.py\n'.encode('utf-8'),
                'trusted allowlist',
            )
            sha_ok = commit_file(root, 'scripts/approved.py', payload, 'approved payload')
            self.assertEqual(
                guard.main(['--repo-dir', str(root), '--commit', sha_ok, '--allowlist-ref', trusted_sha]),
                0,
            )
            sha_mod = commit_file(root, 'scripts/approved.py', payload + b'#x\n', 'tampered payload')
            self.assertEqual(
                guard.main(['--repo-dir', str(root), '--commit', sha_mod, '--allowlist-ref', trusted_sha]),
                1,
            )

    def test_guard_does_not_flag_itself(self) -> None:
        repo_root = Path(__file__).resolve().parents[2]
        guard_bytes = (repo_root / '.github/repo-guard/guard.py').read_bytes()
        self.assertEqual(guard.reasons('.github/repo-guard/guard.py', guard_bytes), [])


if __name__ == '__main__':
    unittest.main()
