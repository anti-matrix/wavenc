import asyncio
import functools
import os
import shutil
import subprocess
import threading
from pathlib import Path

import pytest

pytest.importorskip("textual")
from textual.widgets import Button, DataTable, Static, TabbedContent

from conftest import USER_SALT
from wavenc import core, keys, plot
from wavenc.tui import WavencApp

KEY = "chave123"
# What the commands produce here: tokens made with the salt from the tests' own salt file.
encrypt = functools.partial(core.encrypt, salt=USER_SALT)


def tui_test(test):
    """Run an async test against a live, headless app: test(app, pilot, ...)."""

    # No functools.wraps: pytest would then look for "app" and "pilot" fixtures.
    def wrapper(tmp_path, monkeypatch):
        async def go():
            app = WavencApp(keys.read_salt(None))
            async with app.run_test(size=(80, 24)) as pilot:
                await test(app, pilot, tmp_path, monkeypatch)

        asyncio.run(go())

    wrapper.__name__ = test.__name__
    return wrapper


async def fill(app, pilot, **values):
    for wid, value in values.items():
        widget = app.query_one(f"#{wid}")
        widget.value = value
        await pilot.pause()
        if wid in ("key", "salt", "shared-salt"):
            await key_prepared(app, pilot)


async def key_prepared(app, pilot):
    """Wait for the background work, however busy the machine is. A real hang still fails."""
    for _ in range(100):
        await app.workers.wait_for_complete()
        await pilot.pause()
        if "Preparing" not in text(app, "token-out") + text(app, "name-out"):
            return
        await asyncio.sleep(0.1)
    raise AssertionError("the key was never prepared")


async def press(app, pilot, button):
    app.query_one(f"#{button}", Button).press()
    await pilot.pause()
    await app.workers.wait_for_complete()
    await pilot.pause()


def status(app):
    return str(app.query_one("#status", Static).render())


def text(app, wid):
    return str(app.query_one(f"#{wid}", Static).content)


async def open_folder(app, pilot, folder):
    app.query_one(TabbedContent).active = "folder-tab"
    await fill(app, pilot, key=KEY, folder=str(folder))


@tui_test
async def test_encrypt_shows_token_and_wave_function(app, pilot, tmp_path, monkeypatch):
    await fill(app, pilot, key="other", name="relatório.pdf")
    await fill(app, pilot, key=KEY)
    token = encrypt("relatório.pdf", KEY)
    assert text(app, "token-out") == token
    assert text(app, "encrypt-function") == plot.wave_function(token)
    await fill(app, pilot, name="")
    assert text(app, "token-out") == text(app, "encrypt-function") == ""


@tui_test
async def test_typing_a_key_never_freezes_the_screen(app, pilot, tmp_path, monkeypatch):
    first_seen, real = {}, core.master_key

    def spy(key, salt):
        first_seen.setdefault(key, threading.current_thread())
        return real(key, salt)

    monkeypatch.setattr(core, "master_key", spy)
    await fill(app, pilot, name="a.txt")
    app.query_one("#key").focus()
    await pilot.press("a", "b", "c")
    assert "Preparing" in text(app, "token-out")
    await app.workers.wait_for_complete()
    await pilot.pause()
    assert text(app, "token-out") == encrypt("a.txt", "abc")
    assert list(first_seen) == ["abc"]  # half-typed keys are not worth the wait
    assert first_seen["abc"] is not threading.main_thread()


@tui_test
async def test_decrypt_shows_name_and_wave_function(app, pilot, tmp_path, monkeypatch):
    app.query_one(TabbedContent).active = "decrypt-tab"
    token = encrypt("[b]relatório.pdf", KEY)
    await fill(app, pilot, token=f" {token} ", key=KEY)  # pasted with stray spaces
    assert text(app, "name-out") == "[b]relatório.pdf"
    assert text(app, "decrypt-function") == plot.wave_function(token)


@tui_test
async def test_wrong_key_is_explained_but_the_wave_is_still_readable(app, pilot, tmp_path, monkeypatch):
    token = encrypt("relatório final.pdf", KEY)
    await fill(app, pilot, token=token, key="wrong")
    assert "cannot decode" in text(app, "name-out")
    assert text(app, "decrypt-function") == plot.wave_function(token)


@tui_test
async def test_bad_input_is_explained(app, pilot, tmp_path, monkeypatch):
    await fill(app, pilot, name="a.txt")
    assert "key" in text(app, "token-out")
    await fill(app, pilot, key=KEY, name="x" * 173, token="[not a token]")
    assert "172 bytes" in text(app, "token-out")
    assert "cannot decode" in text(app, "name-out")
    assert text(app, "encrypt-function") == text(app, "decrypt-function") == ""
    await press(app, pilot, "copy-token")
    assert app.clipboard == ""  # never copies an error message


@tui_test
async def test_preview_then_apply_then_reveal(app, pilot, tmp_path, monkeypatch):
    originals = {"[b]report.pdf", "日本語.txt"}
    for n in originals:
        (tmp_path / n).write_text(n, "utf-8")
    await open_folder(app, pilot, tmp_path)
    assert app.query_one("#apply", Button).disabled

    await press(app, pilot, "preview-hide")
    assert {p.name for p in tmp_path.iterdir()} == originals  # preview renames nothing
    table = app.query_one(DataTable)
    assert "[b]report.pdf" in {str(table.get_row_at(i)[0]) for i in range(table.row_count)}

    await press(app, pilot, "apply")
    hidden = {encrypt("[b]report", KEY, b".pdf") + ".pdf", encrypt("日本語", KEY, b".txt") + ".txt"}
    assert {p.name for p in tmp_path.iterdir()} == hidden
    assert app.query_one("#apply", Button).disabled

    await press(app, pilot, "preview-reveal")
    await press(app, pilot, "apply")
    assert {p.name: p.read_text("utf-8") for p in tmp_path.iterdir()} == {n: n for n in originals}


@tui_test
async def test_any_change_discards_the_preview(app, pilot, tmp_path, monkeypatch):
    (tmp_path / "a.txt").touch()
    await open_folder(app, pilot, tmp_path)
    for change in ({"key": "k2"}, {"salt": "ab" * 16}, {"folder": str(tmp_path / ".")+"/"}, {"recursive": True}, {"hide-ext": True}):
        await press(app, pilot, "preview-hide")
        assert not app.query_one("#apply", Button).disabled
        await fill(app, pilot, **change)
        assert app.query_one("#apply", Button).disabled
        assert app.query_one(DataTable).row_count == 0


@tui_test
async def test_folder_problems_are_shown_and_nothing_can_be_applied(app, pilot, tmp_path, monkeypatch):
    (tmp_path / "plain.txt").touch()
    await open_folder(app, pilot, tmp_path)
    await press(app, pilot, "preview-reveal")
    assert "plain.txt" in status(app)
    assert app.query_one("#apply", Button).disabled
    await fill(app, pilot, folder="")
    await press(app, pilot, "preview-hide")
    assert "folder" in status(app).lower()
    await fill(app, pilot, folder=str(tmp_path), key="")
    await press(app, pilot, "preview-hide")
    assert "key" in status(app).lower()


@tui_test
async def test_view_wave_uses_the_current_token_or_selected_row(app, pilot, tmp_path, monkeypatch):
    shown = []
    monkeypatch.setattr(plot, "show", lambda token: shown.append(token) or tmp_path / "w.png")
    await fill(app, pilot, key=KEY, name="a.txt")
    await pilot.press("ctrl+o")
    await app.workers.wait_for_complete()
    assert shown == [encrypt("a.txt", KEY)]

    for n in ("one.txt", "two.txt"):
        (tmp_path / n).touch()
    await open_folder(app, pilot, tmp_path)
    await press(app, pilot, "preview-hide")
    app.query_one(DataTable).move_cursor(row=1)
    await press(app, pilot, "row-wave")
    assert shown[1] == encrypt("two", KEY, b".txt")
    await press(app, pilot, "apply")
    await press(app, pilot, "preview-reveal")
    app.query_one(DataTable).move_cursor(row=0)
    await press(app, pilot, "row-wave")
    assert shown[2] in {encrypt("one", KEY, b".txt"), encrypt("two", KEY, b".txt")}


@tui_test
async def test_view_wave_failure_is_shown(app, pilot, tmp_path, monkeypatch):
    def fail(token):
        raise OSError("no viewer")

    monkeypatch.setattr(plot, "show", fail)
    await press(app, pilot, "encrypt-wave")
    assert "nothing to draw" in status(app).lower()
    await fill(app, pilot, key=KEY, name="a.txt")
    await press(app, pilot, "encrypt-wave")
    assert "no viewer" in status(app)


@tui_test
async def test_copy_buttons(app, pilot, tmp_path, monkeypatch):
    token = encrypt("a.txt", KEY)
    await fill(app, pilot, key=KEY, name="a.txt", token=token)
    await press(app, pilot, "copy-token")
    assert app.clipboard == token
    await press(app, pilot, "copy-name")
    assert app.clipboard == "a.txt"


@tui_test
async def test_view_wave_on_the_decrypt_tab(app, pilot, tmp_path, monkeypatch):
    shown = []
    monkeypatch.setattr(plot, "show", lambda token: shown.append(token) or tmp_path / "w.png")
    app.query_one(TabbedContent).active = "decrypt-tab"
    await fill(app, pilot, token=encrypt("b.txt", KEY))
    await press(app, pilot, "decrypt-wave")
    assert shown == [encrypt("b.txt", KEY)]


@tui_test
async def test_a_text_longer_than_a_file_name_makes_the_round_trip(app, pilot, tmp_path, monkeypatch):
    plaintext = "x" * core.MAX_PLAINTEXT_BYTES
    await fill(app, pilot, key=KEY, name=plaintext)
    token = text(app, "token-out")
    assert token == encrypt(plaintext, KEY)
    await fill(app, pilot, token=token)
    assert text(app, "name-out") == plaintext


@tui_test
async def test_everything_fits_in_an_80x24_terminal(app, pilot, tmp_path, monkeypatch):
    name = "x" * core.MAX_PLAINTEXT_BYTES
    await fill(app, pilot, key=KEY, name=name, token=encrypt(name, KEY))
    for tab in ("encrypt-tab", "decrypt-tab", "folder-tab", "salt-tab"):
        app.query_one(TabbedContent).active = tab
        await pilot.pause()
        for w in app.query(f"#{tab} Input, #{tab} Button, #{tab} Checkbox, #{tab} DataTable, #{tab} .panel, #status"):
            assert app.screen.region.contains_region(w.region), w
            assert w.region.height >= 3 or w.id == "status", w
        if tab == "folder-tab":
            assert app.query_one(DataTable).region.height >= 5


SALT = "ab" * 32
WITH_SALT = {"salt": bytes.fromhex(SALT)}


def title(app):
    return str(app.query_one("#salt").border_title)


@tui_test
async def test_salt_field_shows_its_source_and_can_be_changed(app, pilot, tmp_path, monkeypatch):
    assert "your salt file" in title(app)
    await fill(app, pilot, key=KEY, name="a.txt", salt=SALT)
    assert "typed" in title(app)
    token = encrypt("a.txt", KEY, **WITH_SALT)
    assert text(app, "token-out") == token
    await fill(app, pilot, token=token)
    assert text(app, "name-out") == "a.txt"
    await fill(app, pilot, salt=USER_SALT.hex())
    assert "your salt file" in title(app)
    assert text(app, "token-out") == encrypt("a.txt", KEY)


@pytest.mark.parametrize("bad, reason", [("abcd", "16 bytes"), ("", "salt"), ("xyz", "hex")])
def test_a_bad_or_missing_salt_is_explained_and_blocks_everything(tmp_path, bad, reason):
    async def go():
        app = WavencApp(keys.read_salt(None))
        async with app.run_test(size=(80, 24)) as pilot:
            (tmp_path / "a.txt").touch()
            await fill(app, pilot, name="a.txt")
            await open_folder(app, pilot, tmp_path)
            await fill(app, pilot, salt=bad)
            assert reason in text(app, "token-out")
            await press(app, pilot, "preview-hide")
            assert reason in status(app)
            assert app.query_one("#apply", Button).disabled

    asyncio.run(go())


@tui_test
async def test_folder_uses_the_salt(app, pilot, tmp_path, monkeypatch):
    (tmp_path / "a.txt").touch()
    await fill(app, pilot, salt=SALT)
    await open_folder(app, pilot, tmp_path)
    await press(app, pilot, "preview-hide")
    await press(app, pilot, "apply")
    assert (tmp_path / (encrypt("a", KEY, b".txt", **WITH_SALT) + ".txt")).exists()


@tui_test
async def test_shared_salt_only_when_chosen(app, pilot, tmp_path, monkeypatch):
    await fill(app, pilot, key=KEY, name="a.txt")
    await fill(app, pilot, **{"shared-salt": True})
    assert text(app, "token-out") == core.encrypt("a.txt", KEY, salt=core.SHARED_SALT)
    assert "shared" in title(app) and app.query_one("#salt").disabled
    await fill(app, pilot, **{"shared-salt": False})
    assert text(app, "token-out") == encrypt("a.txt", KEY)
    assert "your salt file" in title(app)


def test_salt_is_never_readable_on_screen_and_the_first_run_is_announced():
    async def go():
        app = WavencApp(keys.Salt(bytes.fromhex(SALT), "x", "from .env"), notice="Created your salt at X.")
        async with app.run_test(size=(80, 24)):
            assert app.query_one("#salt").value == SALT
            assert "from .env" in title(app)
            assert "Created your salt at X." in status(app)
            assert "abab" not in app.export_screenshot()

    asyncio.run(go())


def test_first_run_message_is_shown_in_full_even_with_a_long_path():
    salt = keys.Salt(bytes.fromhex(SALT), "C:\\Users\\" + "x" * 120 + "\\wavenc\\salt", "your salt file", created=True)

    async def go():
        app = WavencApp(salt, notice=keys.created_message(salt))
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            assert "losing" in app.export_screenshot()  # the end of the message: back it up
            for button in app.query("#encrypt-tab Button"):
                assert app.screen.region.contains_region(button.region)

    asyncio.run(go())


@tui_test
async def test_new_salt_is_only_used_after_saving_it_to_dotenv(app, pilot, tmp_path, monkeypatch):
    user_file, env = keys.user_salt_path().read_text(), Path(".env").resolve()
    await fill(app, pilot, key=KEY, name="a.txt")
    assert app.query_one("#save-salt", Button).disabled
    await press(app, pilot, "new-salt")
    assert str(env) in text(app, "salt-info").replace("\n", "")
    assert not env.exists() and text(app, "token-out") == encrypt("a.txt", KEY)

    await press(app, pilot, "discard-salt")
    assert app.query_one("#save-salt", Button).disabled and not env.exists()

    await press(app, pilot, "new-salt")
    await press(app, pilot, "save-salt")
    await key_prepared(app, pilot)
    salt = keys.read_salt(None)
    assert (salt.label, len(salt.value)) == ("from .env", 32)
    assert "from .env" in title(app)
    assert text(app, "token-out") == encrypt("a.txt", KEY, salt=salt.value)
    assert salt.value.hex() not in text(app, "salt-info") + status(app)
    assert keys.user_salt_path().read_text() == user_file

    before = env.read_bytes()  # a second one would make the first unusable
    await press(app, pilot, "new-salt")
    assert app.query_one("#save-salt", Button).disabled
    assert "already" in text(app, "salt-info")
    assert env.read_bytes() == before


@tui_test
async def test_new_salt_is_refused_when_the_environment_would_override_it(app, pilot, tmp_path, monkeypatch):
    monkeypatch.setenv("WAVENC_SALT", SALT)
    await press(app, pilot, "new-salt")
    assert "WAVENC_SALT" in text(app, "salt-info")
    assert app.query_one("#save-salt", Button).disabled


@pytest.mark.skipif(not shutil.which("git"), reason="needs git")
@tui_test
async def test_new_salt_warns_if_git_would_publish_it(app, pilot, tmp_path, monkeypatch):
    subprocess.run(["git", "init", "-q", os.getcwd()], check=True)
    await press(app, pilot, "new-salt")
    assert "git does not ignore" in text(app, "salt-info")
    Path(".gitignore").write_text(".env\n")
    await press(app, pilot, "new-salt")
    assert "git does not ignore" not in text(app, "salt-info")


@tui_test
async def test_decrypt_accepts_a_hidden_file_name(app, pilot, tmp_path, monkeypatch):
    token = encrypt("report", KEY, b".pdf")
    await fill(app, pilot, key=KEY, token=token + ".pdf")
    assert text(app, "name-out") == "report.pdf"
    assert text(app, "decrypt-function") == plot.wave_function(token)
