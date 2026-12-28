import shutil
import subprocess
from pathlib import Path

import pytest

from wavenc import cli
from wavenc.core import encrypt

KEY, NAME = "chave123", "relatório.pdf"
SALT, OTHER = "ab" * 32, "cd" * 32
LINE = f"WAVENC_SALT={SALT}\n"


def run(*args):
    return cli.main([str(a) for a in args])


def token_with(salt):
    return encrypt(NAME, KEY, salt=bytes.fromhex(salt))


def enc(capsys, *args):
    assert run("enc", NAME, KEY, *args) == 0
    return capsys.readouterr().out.strip()


def test_without_a_salt_nothing_changes(capsys):
    assert enc(capsys) == token_with("")


def test_order_is_salt_file_then_environment_then_dotenv(tmp_path, monkeypatch, capsys):
    Path(".env").write_text(LINE)
    assert enc(capsys) == token_with(SALT)
    monkeypatch.setenv("WAVENC_SALT", OTHER)
    assert enc(capsys) == token_with(OTHER)
    (tmp_path / "s").write_text("ef" * 16)
    assert enc(capsys, "--salt-file", tmp_path / "s") == token_with("ef" * 16)


@pytest.mark.parametrize("content", [
    f"# mine\n\nOTHER=1\n{LINE}MORE=x=y\n".encode(),
    f"export WAVENC_SALT = \"{SALT}\"\r\n".encode(),
    f"WAVENC_SALT='{SALT.upper()}'".encode(),
    b"\xef\xbb\xbf" + LINE.encode(),
    LINE.encode("utf-16"),  # PowerShell 5: saltgen > .env
    "NOME=joão\r\n".encode() + LINE.encode("utf-16-le"),  # PowerShell 5: saltgen >> .env
    (LINE + LINE).encode(),
    f"# WAVENC_SALT={OTHER}\n{LINE}".encode(),
])
def test_dotenv_formats(capsys, content):
    Path(".env").write_bytes(content)
    assert enc(capsys) == token_with(SALT)


def test_dotenv_without_a_salt_is_ignored(capsys):
    Path(".env").write_text("OTHER=1\n")
    assert enc(capsys) == token_with("")


@pytest.mark.parametrize("content", [f"{SALT}\n", LINE])
def test_salt_file_may_hold_the_hex_or_the_saltgen_line(tmp_path, capsys, content):
    (tmp_path / "s").write_text(content)
    assert enc(capsys, f"--salt-file={tmp_path / 's'}") == token_with(SALT)


@pytest.mark.parametrize("value, reason", [("zz" * 20, "hex"), ("abc", "hex"), ("ab" * 15, "16 bytes")])
def test_bad_salts_are_explained_without_showing_them(tmp_path, monkeypatch, capsys, value, reason):
    (tmp_path / "s").write_text(value)
    Path(".env").write_text(f"WAVENC_SALT={value}")
    monkeypatch.delenv("WAVENC_SALT", raising=False)
    for args in (["--salt-file", tmp_path / "s"], []):
        assert run("enc", NAME, KEY, *args) == 1
        out, err = capsys.readouterr()
        assert reason in err and value not in out + err
    monkeypatch.setenv("WAVENC_SALT", value)
    assert run("enc", NAME, KEY) == 1
    out, err = capsys.readouterr()
    assert reason in err and "WAVENC_SALT" in err and value not in out + err


@pytest.mark.parametrize("content, reason", [
    (f"{LINE}WAVENC_SALT={OTHER}\n", "different"),  # saltgen >> .env, twice
    (f"OTHER=1{LINE}", "own line"),  # the file did not end with a new line
    ("WAVENC_SALT=\n", "empty"),
])
def test_a_confusing_dotenv_is_an_error_and_never_falls_back_to_the_shared_salt(capsys, content, reason):
    Path(".env").write_text(content)
    assert run("enc", NAME, KEY) == 1
    err = capsys.readouterr().err
    assert reason in err and SALT not in err and OTHER not in err


def test_empty_salt_file_is_an_error(tmp_path, capsys):
    (tmp_path / "s").write_text("\n")
    assert run("enc", NAME, KEY, "--salt-file", tmp_path / "s") == 1
    assert "empty" in capsys.readouterr().err


def test_saltgen_can_be_appended_to_dotenv(capsys):
    assert run("saltgen") == 0
    line, reminder = capsys.readouterr()
    name, value = line.strip().split("=")
    assert name == "WAVENC_SALT" and len(bytes.fromhex(value)) == 32 and line.count("\n") == 1
    assert "Back up" in reminder and value not in reminder
    Path(".env").write_text(line)
    assert enc(capsys) == token_with(value)
    assert run("saltgen") == 0
    assert capsys.readouterr().out != line


def test_hide_and_reveal_use_the_salt_and_say_where_it_came_from(tmp_path, capsys):
    (tmp_path / "a.txt").touch()
    Path(".env").write_text(LINE)
    assert run("hide", tmp_path, KEY) == 0
    out, err = capsys.readouterr()
    assert ".env" in err and SALT not in out + err
    assert (tmp_path / (encrypt("a", KEY, b".txt", bytes.fromhex(SALT)) + ".txt")).exists()
    Path(".env").unlink()
    assert run("reveal", tmp_path, KEY) == 1
    err = capsys.readouterr().err
    assert "default" in err and "salt" in err.split("cannot decode")[1]
    Path(".env").write_text(LINE)
    assert run("reveal", tmp_path, KEY) == 0
    assert (tmp_path / "a.txt").exists()


def test_files_holding_the_secrets_are_never_renamed(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.txt").touch()
    (tmp_path / ".env").write_text(LINE)
    (tmp_path / "my.key").write_text(KEY)
    (tmp_path / "my.salt").write_text(SALT)
    args = [".", "--key-file", "my.key", "--salt-file", "my.salt"]
    assert run("hide", *args) == 0
    assert {".env", "my.key", "my.salt"} < {p.name for p in tmp_path.iterdir()}
    assert not (tmp_path / "a.txt").exists()
    assert ".env" in capsys.readouterr().out.split("left alone")[1]
    assert run("reveal", *args) == 0
    assert {p.name for p in tmp_path.iterdir()} == {"a.txt", ".env", "my.key", "my.salt"}


def test_tui_is_prefilled_or_refuses_a_bad_salt(monkeypatch, capsys):
    tui = pytest.importorskip("wavenc.tui", exc_type=ImportError)
    opened = []
    monkeypatch.setattr(tui.WavencApp, "run", lambda self: opened.append(self.first_salt))
    Path(".env").write_text(LINE)
    assert run("tui") == 0
    assert opened == [SALT]
    Path(".env").write_text("WAVENC_SALT=nope")
    assert run("tui") == 1
    assert "hex" in capsys.readouterr().err and len(opened) == 1


@pytest.mark.skipif(not shutil.which("git"), reason="needs git")
def test_hide_warns_about_a_dotenv_that_git_would_publish(tmp_path, capsys):
    repo, target = tmp_path / "repo", tmp_path / "repo" / "sub" / "photos"
    target.mkdir(parents=True)
    (tmp_path / ".env").write_text(LINE)  # outside the repository: not git's business
    hide = lambda: (run("hide", target, KEY, "--dry-run"), capsys.readouterr().err)[1]
    assert "git" not in hide()
    subprocess.run(["git", "init", "-q", repo], check=True)
    assert "git" not in hide()
    for place in (repo, target):
        (place / ".env").write_text(LINE)
        assert str(place / ".env") in hide() and SALT not in hide()
        (repo / ".gitignore").write_text(".env\n")
        assert "git" not in hide()
        (repo / ".gitignore").unlink()
        (place / ".env").unlink()
