import os
import shutil
import subprocess
from pathlib import Path

import pytest

from conftest import USER_SALT
from wavenc import cli, keys
from wavenc.core import SHARED_SALT, encrypt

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


def test_order_is_salt_file_then_environment_then_dotenv_then_user_file(tmp_path, monkeypatch, capsys):
    assert enc(capsys) == token_with(USER_SALT.hex())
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
    assert enc(capsys) == token_with(USER_SALT.hex())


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
def test_a_confusing_dotenv_is_an_error_and_never_falls_back_to_another_salt(capsys, content, reason):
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
    assert str(keys.user_salt_path()) in err  # it says which salt it tried
    assert "salt" in err.split("cannot decode")[1] and "--shared-salt" in err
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
    monkeypatch.setattr(tui.WavencApp, "run", lambda self: opened.append(self.first_salt.value.hex()))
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


# --- The user salt file ---


def test_user_salt_path(monkeypatch, tmp_path):
    monkeypatch.setenv("APPDATA", str(tmp_path / "roaming"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    assert keys.user_salt_path("win32") == tmp_path / "roaming" / "wavenc" / "salt"
    assert keys.user_salt_path("linux") == keys.user_salt_path("darwin") == tmp_path / "xdg" / "wavenc" / "salt"
    for unusable in ("", "relative/path"):  # the XDG standard says to ignore relative paths
        monkeypatch.setenv("XDG_CONFIG_HOME", unusable)
        assert keys.user_salt_path("linux") == Path.home() / ".config" / "wavenc" / "salt"


@pytest.mark.parametrize("command", ["enc", "hide", "tui"])
def test_first_run_creates_a_salt_once_and_says_so(first_run, tmp_path, capsys, monkeypatch, command):
    if command == "tui":
        tui = pytest.importorskip("wavenc.tui", exc_type=ImportError)
        notices = []
        monkeypatch.setattr(tui.WavencApp, "run", lambda self: notices.append(self.notice))
    args = {"enc": ["enc", NAME, KEY], "hide": ["hide", tmp_path, KEY], "tui": ["tui"]}[command]
    message = f"Created your salt at {first_run}. Back it up with your key: losing either loses your names."
    assert run(*args) == 0
    out, err = capsys.readouterr()
    assert err.count(message) == 1 and message not in out
    salt = first_run.read_text().strip()
    assert len(bytes.fromhex(salt)) == 32 and salt not in out + err
    if os.name != "nt":
        assert first_run.stat().st_mode & 0o777 == 0o600

    assert run(*args) == 0  # the second time it is simply used
    assert "Created" not in capsys.readouterr().err
    assert first_run.read_text().strip() == salt
    if command == "tui":
        assert notices == [message, ""]
    assert enc(capsys) == token_with(salt)


def test_two_first_runs_make_different_salts(first_run):
    made = set()
    for _ in range(2):
        assert run("enc", NAME, KEY) == 0
        made.add(first_run.read_text())
        first_run.unlink()
    assert len(made) == 2


@pytest.mark.parametrize("args", [["dec", "x"], ["reveal", "."]])
def test_dec_and_reveal_never_create_a_salt(first_run, capsys, args):
    assert run(*args, KEY) == 1
    err = capsys.readouterr().err
    assert "no salt" in err and "--shared-salt" in err and str(first_run) in err
    assert not first_run.parent.exists()


@pytest.mark.parametrize("other", ["file", "environment", "dotenv", "shared"])
def test_nothing_is_created_when_another_salt_is_used(first_run, tmp_path, monkeypatch, other):
    args = []
    if other == "file":
        (tmp_path / "s").write_text(SALT)
        args = ["--salt-file", tmp_path / "s"]
    elif other == "environment":
        monkeypatch.setenv("WAVENC_SALT", SALT)
    elif other == "dotenv":
        Path(".env").write_text(LINE)
    else:
        args = ["--shared-salt"]
    assert run("enc", NAME, KEY, *args) == 0
    assert not first_run.parent.exists()


@pytest.mark.parametrize("content", ["", "\n", "not hex", "abcd"])
@pytest.mark.parametrize("command", ["enc", "hide", "dec", "reveal", "tui"])
def test_an_invalid_salt_file_is_an_error_and_is_never_replaced(tmp_path, capsys, content, command):
    path = keys.user_salt_path()
    path.write_text(content)
    (tmp_path / "a.txt").touch()
    args = {"enc": [NAME, KEY], "dec": ["x", KEY], "tui": []}.get(command, [tmp_path, KEY])
    if command == "tui":
        pytest.importorskip("textual")
    assert run(command, *args) == 1
    err = capsys.readouterr().err
    assert str(path) in err and "salt" in err
    assert path.read_text() == content
    assert [p.name for p in tmp_path.iterdir()] == ["a.txt"]


def test_creating_never_overwrites_even_if_the_file_appears_at_the_last_moment():
    path = keys.user_salt_path()
    with pytest.raises(FileExistsError):
        keys.create_salt_file(path)
    assert path.read_text().strip() == USER_SALT.hex()


def test_when_the_salt_cannot_be_saved_nothing_is_hidden(first_run, tmp_path, capsys):
    first_run.parent.write_text("a file where the folder should go")
    (tmp_path / "a.txt").touch()
    assert run("hide", tmp_path, KEY) == 1
    assert "error" in capsys.readouterr().err
    assert (tmp_path / "a.txt").exists()


def test_the_user_salt_file_is_never_renamed(capsys):
    path = keys.user_salt_path()
    assert run("hide", path.parent, KEY) == 0
    assert path.exists()


# --- The shared salt, only on purpose ---


def test_shared_salt_flag(tmp_path, capsys):
    token = encrypt(NAME, KEY, salt=SHARED_SALT)  # as made by 0.4.1
    assert enc(capsys, "--shared-salt") == token
    assert run("dec", token, KEY) == 1
    assert "--shared-salt" in capsys.readouterr().err
    assert run("dec", token, KEY, "--shared-salt") == 0
    assert capsys.readouterr().out.strip() == NAME
    (tmp_path / "a.txt").touch()
    assert run("hide", tmp_path, KEY, "--shared-salt") == 0
    assert (tmp_path / (encrypt("a", KEY, b".txt", SHARED_SALT) + ".txt")).exists()
    assert "shared" in capsys.readouterr().err
    assert run("reveal", tmp_path, KEY, "--shared-salt") == 0
    assert (tmp_path / "a.txt").exists()


def test_shared_salt_wins_over_a_broken_one_but_not_together_with_a_salt_file(tmp_path, capsys):
    keys.user_salt_path().write_text("broken")
    assert enc(capsys, "--shared-salt") == encrypt(NAME, KEY, salt=SHARED_SALT)
    (tmp_path / "s").write_text(SALT)
    assert run("enc", NAME, KEY, "--shared-salt", "--salt-file", tmp_path / "s") == 1
    assert "not both" in capsys.readouterr().err


# --- Adding a salt to .env (the TUI's "New salt") ---


@pytest.mark.parametrize("before", [None, "", "OTHER=1\n", "OTHER=1"])
def test_append_salt_keeps_the_rest_of_dotenv(capsys, before):
    if before is not None:
        Path(".env").write_text(before)
    keys.append_env_salt(Path(".env"), bytes.fromhex(SALT))
    lines = Path(".env").read_text().splitlines()
    assert lines == ([before.strip()] if before else []) + [LINE.strip()]
    assert enc(capsys) == token_with(SALT)


@pytest.mark.parametrize("before", [LINE.encode(), b"WAVENC_SALT=\n", "OTHER=1\n".encode("utf-16")])
def test_append_salt_refuses_a_dotenv_it_would_break(before):
    Path(".env").write_bytes(before)
    with pytest.raises(keys.WavencError):
        keys.append_env_salt(Path(".env"), bytes.fromhex(OTHER))
    assert Path(".env").read_bytes() == before
