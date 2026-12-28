import asyncio
import threading

import pytest

pytest.importorskip("textual")
from textual.widgets import Button, DataTable, Static, TabbedContent

from wavenc import core, plot
from wavenc.core import encrypt
from wavenc.tui import WavencApp

KEY = "chave123"


def tui_test(test):
    """Run an async test against a live, headless app: test(app, pilot, ...)."""

    # No functools.wraps: pytest would then look for "app" and "pilot" fixtures.
    def wrapper(tmp_path, monkeypatch):
        async def go():
            app = WavencApp()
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
        if wid in ("key", "salt"):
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

    def spy(key, salt=b""):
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
    await fill(app, pilot, key=KEY, name="x" * 88, token="[not a token]")
    assert "87 bytes" in text(app, "token-out")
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
async def test_everything_fits_in_an_80x24_terminal(app, pilot, tmp_path, monkeypatch):
    name = "x" * 87
    await fill(app, pilot, key=KEY, name=name, token=encrypt(name, KEY))
    for tab in ("encrypt-tab", "decrypt-tab", "folder-tab"):
        app.query_one(TabbedContent).active = tab
        await pilot.pause()
        for w in app.query(f"#{tab} Input, #{tab} Button, #{tab} Checkbox, #{tab} DataTable, #{tab} .panel, #status"):
            assert app.screen.region.contains_region(w.region), w
            assert w.region.height >= 3 or w.id == "status", w
    assert app.query_one(DataTable).region.height >= 5


SALT = "ab" * 32


@tui_test
async def test_salt_field(app, pilot, tmp_path, monkeypatch):
    field = app.query_one("#salt")
    assert (field.value, field.placeholder) == ("", "default (shared)")
    await fill(app, pilot, key=KEY, name="a.txt", salt=SALT)
    token = encrypt("a.txt", KEY, salt=bytes.fromhex(SALT))
    assert text(app, "token-out") == token
    await fill(app, pilot, token=token)
    assert text(app, "name-out") == "a.txt"
    await fill(app, pilot, salt="")
    assert text(app, "token-out") == encrypt("a.txt", KEY)


@tui_test
async def test_bad_salt_is_explained_and_blocks_everything(app, pilot, tmp_path, monkeypatch):
    (tmp_path / "a.txt").touch()
    await fill(app, pilot, name="a.txt")
    await open_folder(app, pilot, tmp_path)
    await fill(app, pilot, salt="abcd")
    assert "16 bytes" in text(app, "token-out")
    await press(app, pilot, "preview-hide")
    assert "16 bytes" in status(app)
    assert app.query_one("#apply", Button).disabled


@tui_test
async def test_folder_uses_the_salt(app, pilot, tmp_path, monkeypatch):
    (tmp_path / "a.txt").touch()
    await fill(app, pilot, salt=SALT)
    await open_folder(app, pilot, tmp_path)
    await press(app, pilot, "preview-hide")
    await press(app, pilot, "apply")
    assert (tmp_path / (encrypt("a", KEY, b".txt", bytes.fromhex(SALT)) + ".txt")).exists()


def test_salt_field_is_prefilled_and_not_readable_on_screen():
    async def go():
        app = WavencApp(salt=SALT)
        async with app.run_test(size=(80, 24)):
            assert app.query_one("#salt").value == SALT
            assert "abab" not in app.export_screenshot()

    asyncio.run(go())


@tui_test
async def test_decrypt_accepts_a_hidden_file_name(app, pilot, tmp_path, monkeypatch):
    token = encrypt("report", KEY, b".pdf")
    await fill(app, pilot, key=KEY, token=token + ".pdf")
    assert text(app, "name-out") == "report.pdf"
    assert text(app, "decrypt-function") == plot.wave_function(token)
