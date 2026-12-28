import os

import pytest

from wavenc import cli, files
from wavenc.core import encrypt

KEY = "chave123"
FILES = ["report.pdf", "relatório final.pdf", "archive.tar.gz", "README", ".gitignore", "日本語 🌊.txt"]


def tree(root):
    """Every file under root, as relative path -> contents."""
    return {p.relative_to(root).as_posix(): p.read_text("utf-8") for p in root.rglob("*") if p.is_file()}


@pytest.fixture
def folder(tmp_path):
    (tmp_path / "sub").mkdir()
    for name in FILES + ["sub/inner.txt"]:
        (tmp_path / name).write_text(name, "utf-8")
    return tmp_path


def run(*args):
    return cli.main([str(a) for a in args])


def test_enc_and_dec(capsys):
    assert run("enc", "relatório final.pdf", KEY) == 0
    token = capsys.readouterr().out.strip()
    assert token == encrypt("relatório final.pdf", KEY)
    assert run("dec", token, KEY) == 0
    assert capsys.readouterr().out.strip() == "relatório final.pdf"


def test_dec_accepts_token_starting_with_dash(capsys):
    name = next(n for n in (c * k for k in range(1, 88) for c in "abcxyz") if encrypt(n, KEY).startswith("-"))
    assert run("dec", encrypt(name, KEY), KEY) == 0
    assert capsys.readouterr().out.strip() == name


def test_name_and_key_may_start_with_a_dash(capsys):
    assert run("enc", "-draft.txt", "-key") == 0
    token = capsys.readouterr().out.strip()
    assert run("dec", token, "-key") == 0
    assert capsys.readouterr().out.strip() == "-draft.txt"


@pytest.mark.parametrize("args", [("enc", "", KEY), ("dec", "abc", KEY)])
def test_bad_input_is_an_error_message_not_a_traceback(args, capsys):
    assert run(*args) == 1
    assert "error" in capsys.readouterr().err


def test_wrong_key_is_always_reported_even_for_one_letter_names(capsys, fast_keys):
    token = encrypt("a", KEY)
    for n in range(500):
        assert run("dec", token, f"wrong{n}") == 1
    assert capsys.readouterr().out == ""


def test_hide_keeps_extension_and_leaves_subfolders_alone(folder):
    assert run("hide", folder, KEY) == 0
    after = tree(folder)
    assert after[encrypt("report", KEY) + ".pdf"] == "report.pdf"
    assert after[encrypt(".gitignore", KEY)] == ".gitignore"
    assert "sub/inner.txt" in after


@pytest.mark.parametrize("flags", [[], ["--hide-ext"], ["--recursive"], ["--recursive", "--hide-ext"]])
def test_hide_then_reveal_restores_everything(folder, flags):
    before = tree(folder)
    assert run("hide", folder, KEY, *flags) == 0
    assert not set(FILES) & set(tree(folder))
    assert ("sub/inner.txt" in tree(folder)) == ("--recursive" not in flags)
    assert run("reveal", folder, KEY, *[f for f in flags if f == "--recursive"]) == 0
    assert tree(folder) == before


def test_hide_ext_hides_the_extension(folder):
    assert run("hide", folder, KEY, "--hide-ext") == 0
    assert encrypt("report.pdf", KEY) in tree(folder)


def test_dry_run_prints_but_changes_nothing(folder, capsys):
    before = tree(folder)
    assert run("hide", folder, KEY, "--dry-run") == 0
    assert f"report.pdf → {encrypt('report', KEY)}.pdf" in capsys.readouterr().out
    assert tree(folder) == before


def test_existing_target_aborts_before_any_rename(folder, capsys):
    (folder / (encrypt("report", KEY) + ".pdf")).write_text("precious", "utf-8")
    before = tree(folder)
    assert run("hide", folder, KEY) == 1
    assert "already exists" in capsys.readouterr().err
    assert tree(folder) == before


def test_two_files_with_the_same_target_abort(folder, capsys, monkeypatch):
    monkeypatch.setattr(files, "encrypt", lambda name, key: "same")
    before = tree(folder)
    assert run("hide", folder, KEY, "--hide-ext") == 1
    assert "collision" in capsys.readouterr().err
    assert tree(folder) == before


def test_targets_that_differ_only_by_case_never_overwrite(tmp_path, capsys, monkeypatch):
    for name in ("one", "two"):
        (tmp_path / name).write_text(name, "utf-8")
    if not (tmp_path / "ONE").exists():
        pytest.skip("this filesystem is case-sensitive, so the names do not collide")
    monkeypatch.setattr(files, "encrypt", lambda name, key: "Token" if name == "one" else "tOKEN")
    assert run("hide", tmp_path, KEY) == 1
    assert "collision" in capsys.readouterr().err
    assert tree(tmp_path) == {"one": "one", "two": "two"}


@pytest.mark.parametrize("stem, reason", [("x" * 88, "87 bytes"), ("x" * 87, "255")])
def test_name_that_cannot_be_hidden_aborts(tmp_path, capsys, stem, reason):
    (tmp_path / "ok.txt").write_text("ok", "utf-8")
    (tmp_path / f"{stem}.txt").write_text("long", "utf-8")
    before = tree(tmp_path)
    assert run("hide", tmp_path, KEY) == 1
    assert reason in capsys.readouterr().err
    assert tree(tmp_path) == before


def test_failed_rename_rolls_back_earlier_ones(folder, capsys, monkeypatch):
    before, real, calls = tree(folder), os.rename, []

    def flaky(src, dst):
        calls.append(src)
        if len(calls) == 3:
            raise OSError("disk trouble")
        real(src, dst)

    monkeypatch.setattr(os, "rename", flaky)
    assert run("hide", folder, KEY) == 1
    assert "disk trouble" in capsys.readouterr().err
    assert tree(folder) == before


@pytest.mark.parametrize("name", ["README", "README12", "holiday photo.jpg"])
def test_reveal_refuses_files_it_did_not_hide(tmp_path, capsys, name):
    (tmp_path / name).write_text("plain", "utf-8")
    assert run("reveal", tmp_path, KEY) == 1
    assert name in capsys.readouterr().err
    assert tree(tmp_path) == {name: "plain"}


@pytest.mark.parametrize("name", ["../escaped", "a/b", ".."])
def test_reveal_never_leaves_the_folder(tmp_path, capsys, name):
    box = tmp_path / "box"
    box.mkdir()
    (box / encrypt(name, KEY)).write_text("x", "utf-8")
    before = tree(tmp_path)
    assert run("reveal", box, KEY) == 1
    assert "not a valid file name" in capsys.readouterr().err
    assert tree(tmp_path) == before


def test_missing_directory_is_an_error(tmp_path, capsys):
    assert run("hide", tmp_path / "nope", KEY) == 1
    assert "not a directory" in capsys.readouterr().err


def test_plot_writes_png(tmp_path):
    pytest.importorskip("matplotlib")
    out = tmp_path / "wave.png"
    assert run("plot", encrypt("report.pdf", KEY), out) == 0
    assert out.read_bytes().startswith(b"\x89PNG")


@pytest.mark.parametrize("args", [(), ("tui",)])
def test_tui_opens_by_name_or_by_default(monkeypatch, args):
    tui = pytest.importorskip("wavenc.tui", exc_type=ImportError)
    opened = []
    monkeypatch.setattr(tui.WavencApp, "run", lambda self: opened.append(self))
    assert run(*args) == 0
    assert len(opened) == 1


def test_tui_without_textual_says_what_to_install(monkeypatch, capsys):
    import sys

    monkeypatch.setitem(sys.modules, "textual", None)
    monkeypatch.delitem(sys.modules, "wavenc.tui", raising=False)
    assert run("tui") == 1
    assert "pip install" in capsys.readouterr().err
