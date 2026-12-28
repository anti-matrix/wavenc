import base64
import functools
import getpass

import pytest

from conftest import USER_SALT
from wavenc import cli, core

NAME = "relatório.pdf"
# What the commands produce here: tokens made with the salt from the tests' own salt file.
encrypt = functools.partial(core.encrypt, salt=USER_SALT)


@pytest.fixture(autouse=True)
def no_unexpected_prompt(monkeypatch):
    answer_prompt(monkeypatch)


def answer_prompt(monkeypatch, *answers):
    """Make the hidden prompt return these answers; any further prompt fails the test."""
    left = list(answers)

    def fake(prompt=""):
        assert left, "unexpected prompt"
        return left.pop(0)

    monkeypatch.setattr(getpass, "getpass", fake)
    return left


def run(*args):
    return cli.main([str(a) for a in args])


def enc(capsys, *args):
    """Run `enc` and return (token, stderr)."""
    assert run("enc", NAME, *args) == 0
    out, err = capsys.readouterr()
    return out.strip(), err


@pytest.mark.parametrize("content", [
    b"file key", b"file key\n", b"file key\r\nsecond line\n",
    "\ufefffile key\r\n".encode("utf-8"),  # what PowerShell's > can write
    "file key\r\n".encode("utf-16"),
])
def test_key_file(tmp_path, capsys, content):
    (tmp_path / "k").write_bytes(content)
    assert enc(capsys, "--key-file", tmp_path / "k") == (encrypt(NAME, "file key"), "")
    assert enc(capsys, f"--key-file={tmp_path / 'k'}") == (encrypt(NAME, "file key"), "")


def test_key_file_keeps_spaces(tmp_path, capsys):
    (tmp_path / "k").write_text(" key \n", "utf-8")
    assert enc(capsys, "--key-file", tmp_path / "k")[0] == encrypt(NAME, " key ")


def test_environment_variable(monkeypatch, capsys):
    monkeypatch.setenv("WAVENC_KEY", "env key")
    assert enc(capsys) == (encrypt(NAME, "env key"), "")


def test_prompt(monkeypatch, capsys):
    answer_prompt(monkeypatch, "typed key")
    assert enc(capsys) == (encrypt(NAME, "typed key"), "")


def test_priority_is_file_then_environment_then_prompt(tmp_path, monkeypatch, capsys):
    (tmp_path / "k").write_text("file key", "utf-8")
    monkeypatch.setenv("WAVENC_KEY", "env key")
    left = answer_prompt(monkeypatch, "typed key")
    assert enc(capsys, "--key-file", tmp_path / "k")[0] == encrypt(NAME, "file key")
    assert enc(capsys)[0] == encrypt(NAME, "env key")
    monkeypatch.setenv("WAVENC_KEY", "")  # empty counts as not set
    assert left and enc(capsys)[0] == encrypt(NAME, "typed key")


def test_key_argument_still_works_but_warns_without_showing_the_key(monkeypatch, capsys):
    monkeypatch.setenv("WAVENC_KEY", "env key")
    token, err = enc(capsys, "argument key")
    assert token == encrypt(NAME, "argument key")
    assert "shell history" in err and err.count("\n") == 1
    assert "argument key" not in err


def test_dec_with_a_token_starting_with_dash_and_a_key_file(tmp_path, capsys):
    (tmp_path / "k").write_text("chave123", "utf-8")
    name = next(n for n in (f"IMG_{i}" for i in range(5000)) if encrypt(n, "chave123").startswith("-"))
    for args in (["--key-file", tmp_path / "k", encrypt(name, "chave123")],
                 [encrypt(name, "chave123"), "--key-file", tmp_path / "k"]):
        assert run("dec", *args) == 0
        assert capsys.readouterr().out.strip() == name


def test_hide_asks_twice_and_reveal_once(tmp_path, monkeypatch):
    (tmp_path / "a.txt").touch()
    left = answer_prompt(monkeypatch, "k", "k", "k")
    assert run("hide", tmp_path) == 0
    assert left == ["k"]
    assert not (tmp_path / "a.txt").exists()
    assert run("reveal", tmp_path) == 0
    assert (tmp_path / "a.txt").exists()


def test_hide_stops_if_the_two_keys_differ(tmp_path, monkeypatch, capsys):
    (tmp_path / "a.txt").touch()
    answer_prompt(monkeypatch, "k", "typo")
    assert run("hide", tmp_path) == 1
    assert "match" in capsys.readouterr().err
    assert (tmp_path / "a.txt").exists()


def test_problems_with_the_key_are_explained(tmp_path, monkeypatch, capsys):
    (tmp_path / "empty").write_text("\n", "utf-8")
    assert run("enc", NAME, "--key-file", tmp_path / "empty") == 1
    assert "empty" in capsys.readouterr().err
    assert run("enc", NAME, "--key-file", tmp_path / "missing") == 1
    assert "missing" in capsys.readouterr().err
    assert run("enc", NAME, "key", "--key-file", tmp_path / "empty") == 1
    assert "not both" in capsys.readouterr().err
    answer_prompt(monkeypatch, "")
    assert run("enc", NAME) == 1
    assert "empty" in capsys.readouterr().err


@pytest.mark.parametrize("error", [KeyboardInterrupt, EOFError])
def test_leaving_the_prompt_is_not_a_traceback(monkeypatch, capsys, error):
    def leave(prompt=""):
        raise error

    monkeypatch.setattr(getpass, "getpass", leave)
    assert run("enc", NAME) == 1
    assert "no key" in capsys.readouterr().err


@pytest.mark.parametrize("args", [["--dry-rum"], ["--keyfile=x"], ["key", "--dry-rum"]])
def test_a_mistyped_option_is_never_taken_as_the_key(tmp_path, args):
    (tmp_path / "a.txt").touch()
    with pytest.raises(SystemExit):
        run("hide", tmp_path, *args)
    assert (tmp_path / "a.txt").exists()


def test_options_and_arguments_mix_in_any_order(tmp_path):
    (tmp_path / "a.txt").touch()
    for args in ([tmp_path, "--dry-run", "k"], ["--dry-run", tmp_path, "k"], [tmp_path, "k", "--dry-run"]):
        assert run("hide", *args) == 0
        assert (tmp_path / "a.txt").exists()


def test_keygen(capsys):
    assert run("keygen") == 0
    key, reminder = capsys.readouterr()  # only the key goes to stdout, so it can be saved with >
    assert len(key.strip()) == 22 and len(base64.urlsafe_b64decode(key.strip() + "==")) == 16
    assert "store" in reminder.lower() and reminder.count("\n") == 1
    assert run("keygen") == 0
    assert capsys.readouterr().out != key
