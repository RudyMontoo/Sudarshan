"""PROP-027 against the real Gitleaks: sharing a run hides nothing `redact` finds.

Each hostile file is made at run time, so no scanner matches this source file.
"""

from __future__ import annotations

import base64
import hashlib
import shutil

import pytest
from sudarshan_shield.clean_files import clean_files
from sudarshan_shield.secret_scan import Gitleaks

from tests._support import fake_secret

pytestmark = pytest.mark.integration

MARKER = "-----BEGIN RSA PRIVATE " + "KEY-----"
PLAIN = {f"src/plain{n}.py": f"def f{n}(a):\n    return a + {n}\n" for n in range(6)}


def digest(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def token(label: str) -> str:
    return "gh" + "p_" + digest(label)[:36]


def mixed(label: str) -> str:
    """Capitals, small letters and digits, which the generic rule wants to see."""
    raw = base64.b64encode(hashlib.sha384(label.encode()).digest()).decode()
    return raw.replace("+", "x").replace("/", "y")[:40]


def hostile() -> dict[str, tuple[str, str]]:
    """What the file tries, and (its text, the secret that must not be stored)."""
    t = token
    generic, weak = mixed("generic"), fake_secret("weak")
    listed = {
        "plain": (f"x = '{t('a')}'\n", t("a")),
        "allow comment": (f"x = '{t('b')}' # gitleaks:" + "allow\n", t("b")),
        "pdf": ("%PDF-1.7\n" + t("c"), t("c")),
        "zip": ("PK\x03\x04" + t("d"), t("d")),
        "gzip": ("\x1f\x8b\x08" + t("e"), t("e")),
        "nul": ("\0" * 600 + t("f"), t("f")),
        "tar": ("\0" * 257 + "ustar\0" + t("g"), t("g")),
        "iso": (" " * 19_000 + "\n" + " " * 13_768 + "CD001" + t("h"), t("h")),
        "terraform.tf": (f'admin_password = "{weak}"\n', weak),
        "generic": (f'api_key = "{generic}"\n', generic),
        "import excuse": (f'import {{ a }}; api_key = "{generic}"\n', generic),
        "php": ("define('AUTH_" + f"KEY', '{generic}');\n", generic),
        "NuGet.Config": (
            '<add key="ClearText' + f'Password" value="{weak}" />\n',
            weak,
        ),
        "k8s.yaml": ("kind: Sec" + f"ret\ndata:\n  a: {generic}\n", generic),
        "cut key": (f"{MARKER}\n{mixed('k')}\n", mixed("k")),
        "encoded": (
            base64.b64encode(("token=" + t("i")).encode()).decode(),
            base64.b64encode(t("i").encode()).decode()[:20],
        ),
        "end of a long file": ("a = 1\n" * 40_000 + t("j"), t("j")),
        "middle of a long file": (
            "a = 1\n" * 7_490 + t("k") + "\nb = 2" * 9_000,
            t("k"),
        ),
        "after a long line": (
            "a = 1\n" * 6_660
            + "b" * 5_000
            + f' api_key =\n\n"{generic}"\n'
            + "c = 1\n" * 99,
            generic,
        ),
        "prod.tfvars": (f'admin_password = "{weak}"\n', weak),
        "two lines": ("a = 1\n" * 7_499 + f'api_key =\n  "{generic}"\n', generic),
    }
    return listed


@pytest.fixture
def scanner() -> Gitleaks:
    path = shutil.which("gitleaks")
    if path is None:
        pytest.skip("gitleaks is not installed (P2-6 task log §9)")
    return Gitleaks(gitleaks_path=path)


def test_dt11_no_hostile_file_keeps_its_secret(scanner: Gitleaks) -> None:
    attacks = hostile()
    cleaned = clean_files(PLAIN | {n: t for n, (t, _) in attacks.items()}, scanner)
    kept = "\n".join(cleaned.files.values())
    assert [name for name, (_, secret) in attacks.items() if secret in kept] == []
    assert PLAIN.items() <= cleaned.files.items()


@pytest.mark.parametrize("name", list(hostile()))
def test_dt11_each_hostile_file_is_caught_without_help_from_another(
    scanner: Gitleaks, name: str
) -> None:
    """A finding in one file sends its whole group to the careful scan, which could
    cover for a miss when all the attacks share one group."""
    text, secret = hostile()[name]
    cleaned = clean_files(PLAIN | {name: text}, scanner)
    assert secret not in "\n".join(cleaned.files.values())
    assert PLAIN.items() <= cleaned.files.items()


@pytest.mark.parametrize(
    "beside",
    ['api_key = "', "api_key =", "password: '", '"""', "/*", "<!--", "x\\", "\0" * 2000]
    + [
        "A" * 2000,
        "eyJ",
        "example EXAMPLE test",
        "\u202e",
        "`",
        'api_key = "aaaaaaaaaa',
    ],
)
def test_dt11_a_file_cannot_hide_a_secret_in_its_neighbour(
    scanner: Gitleaks, beside: str
) -> None:
    secrets = {"t": token("n"), "g": mixed("n")}
    files = {
        "0": beside,
        "t": f"{secrets['t']}\n",
        "1": beside,
        "g": f'api_key = "{secrets["g"]}"\n',
        "2": beside,
    }
    cleaned = clean_files(files, scanner)
    kept = "\n".join(cleaned.files.values())
    assert not any(secret in kept for secret in secrets.values())


def test_dt11_a_secret_does_not_survive_in_a_name_or_in_another_file(
    scanner: Gitleaks,
) -> None:
    value = mixed("shared")
    files = {
        f"d/{token('name')}.txt": "hello\n",
        "a.py": f'api_key = "{value}"\n',
        "docs/b.md": f"use {value} to log in\n",
    }
    cleaned = clean_files(PLAIN | files, scanner)
    kept = repr((cleaned.files, cleaned.left_out))
    assert value not in kept
    assert token("name") not in kept
    assert cleaned.files["docs/b.md"].startswith("use ")


def test_dt11_the_scanned_repo_cannot_configure_the_scan(
    scanner: Gitleaks, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITLEAKS_CONFIG_TOML", "title = 'nothing'")
    files = {
        ".gitleaks.toml": "title = 'x'\n",
        ".gitleaksignore": "a\n",
        "a": token("z"),
    }
    assert token("z") not in "".join(clean_files(files, scanner).files.values())
