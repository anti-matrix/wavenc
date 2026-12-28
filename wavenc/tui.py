"""Terminal app for wavenc. Needs textual."""
import asyncio
import os
import secrets
from pathlib import Path

from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.widgets import Button, Checkbox, DataTable, Footer, Input, Static, TabbedContent, TabPane

from . import core, plot
from .core import MAX_PLAINTEXT_BYTES, SHARED_SALT, encrypt
from .files import (
    WavencError, git_would_publish, hidden_name, plan_renames, rename_all, revealed_name, unignored_env,
)
from .keys import SALT_BYTES, SALT_NAME, Salt, append_env_salt, check_env_has_no_salt, parse_salt, user_salt_path


class WavencApp(App):
    TITLE = "wavenc"
    CSS = """
    Input, .panel { border-title-color: $text-muted; }
    .panel { height: auto; min-height: 3; border: round $surface-lighten-2; padding: 0 1; }
    .function { height: 1fr; }
    #token-box { max-height: 45%; }  /* the longest tokens scroll on a small screen */
    #token-out.error { color: $text-error; }
    .panel.error, #status.error { color: $text-error; }
    TabbedContent, ContentSwitcher, TabPane { height: 1fr; padding: 0; }
    Horizontal { height: 3; }
    #key { width: 3fr; }
    #salt { width: 2fr; }
    Horizontal Button { margin-right: 1; min-width: 12; }
    DataTable { height: 1fr; }
    #status { height: auto; min-height: 2; max-height: 6; padding: 0 1; }
    """
    BINDINGS = [("ctrl+o", "view_wave", "View wave"), ("ctrl+q", "quit", "Quit")]

    def __init__(self, salt: Salt, notice: str = ""):
        super().__init__()
        self.first_salt = salt
        self.notice = notice
        self.salt_labels = {salt.value: salt.label}  # where each known salt came from
        self.new_salt = b""  # made by "New salt" and not saved yet
        self.ready = None  # the (key, salt) that is prepared and can be used without a pause
        self.token = ""  # result of the Encrypt tab, "" if there is none
        self.name_found = ""  # result of the Decrypt tab, "" if there is none
        self.plan: list[tuple[Path, Path]] = []
        self.revealing = False

    def compose(self) -> ComposeResult:
        # The key is shown on purpose: a typo in a hidden key would lose the names.
        # The salt is masked: it is pasted or prefilled, not typed.
        with Horizontal():
            yield self._input("key", "Key", "used for everything below")
            yield self._input("salt", "Salt", "paste your salt (hex)", value=self.first_salt.value.hex(), password=True)
        with TabbedContent():
            with TabPane("Encrypt", id="encrypt-tab"):
                yield self._input("name", "Plaintext", f"type a short text or a file name, up to {MAX_PLAINTEXT_BYTES} bytes")
                yield self._scrolling("token-out", "Token", id="token-box")
                yield self._scrolling("encrypt-function", "Wave function", classes="panel function")
                with Horizontal():
                    yield Button("Copy token", id="copy-token")
                    yield Button("View wave", id="encrypt-wave")
            with TabPane("Decrypt", id="decrypt-tab"):
                yield self._input("token", "Token", "paste a token or a hidden file name")
                yield self._panel("name-out", "Plaintext")
                yield self._scrolling("decrypt-function", "Wave function", classes="panel function")
                with Horizontal():
                    yield Button("Copy plaintext", id="copy-name")
                    yield Button("View wave", id="decrypt-wave")
            with TabPane("Folder", id="folder-tab"):
                yield self._input("folder", "Folder", "path of the folder to rename files in")
                with Horizontal():
                    yield Checkbox("Subfolders", id="recursive")
                    yield Checkbox("Hide extensions", id="hide-ext")
                with Horizontal():
                    yield Button("Preview hide", id="preview-hide")
                    yield Button("Preview reveal", id="preview-reveal")
                    yield Button("Rename", id="apply", variant="primary", disabled=True)
                    yield Button("View wave", id="row-wave")
                yield DataTable(cursor_type="row")
            with TabPane("Salt", id="salt-tab"):
                yield self._panel("salt-info", "Salt")
                with Horizontal():
                    yield Button("New salt", id="new-salt")
                    yield Button("Save to .env", id="save-salt", variant="primary", disabled=True)
                    yield Button("Discard", id="discard-salt", disabled=True)
                yield Checkbox("Use shared salt (legacy)", id="shared-salt")
        yield Static(id="status", markup=False)
        yield Footer()

    @staticmethod
    def _input(id: str, title: str, hint: str, **options) -> Input:
        field = Input(id=id, placeholder=hint, **options)
        field.border_title = title
        return field

    @staticmethod
    def _panel(id: str, title: str) -> Static:
        panel = Static(id=id, classes="panel", markup=False)
        panel.border_title = title
        return panel

    @staticmethod
    def _scrolling(content_id: str, title: str, classes: str = "panel", **options) -> VerticalScroll:
        box = VerticalScroll(Static(id=content_id, markup=False), classes=classes, **options)
        box.border_title = title
        return box

    def on_mount(self) -> None:
        self.query_one(DataTable).add_columns("Old name", "New name")
        self.show_salt_info()
        self.show_salt_source()
        self.say(self.notice or "Experimental. Enter a key to start.")

    def say(self, message: object, error: bool = False) -> None:
        self.query_one("#status", Static).set_class(error, "error").update(str(message))

    def field(self, id: str) -> str:
        return self.query_one(f"#{id}", Input).value

    # --- Salt ---

    def salt(self) -> bytes:
        """The salt to use now: the shared one only if it was chosen."""
        if self.query_one("#shared-salt", Checkbox).value:
            return SHARED_SALT
        if not self.field("salt").strip():
            raise WavencError("Enter a salt, or choose the shared one on the Salt tab.")
        return parse_salt(self.field("salt"))

    def show_salt_source(self) -> None:
        shared = self.query_one("#shared-salt", Checkbox).value
        try:
            source = "shared (legacy)" if shared else self.salt_labels.get(self.salt(), "typed here")
        except WavencError:
            source = "not usable"
        field = self.query_one("#salt", Input)
        field.border_title = f"Salt: {source}"
        field.disabled = shared

    def show_salt_info(self, message: object = "", error: bool = False) -> None:
        self.query_one("#save-salt", Button).disabled = not self.new_salt
        self.query_one("#discard-salt", Button).disabled = not self.new_salt
        self.query_one("#salt-info", Static).set_class(error, "error").update(str(message) or (
            f"Your own salt file is {user_salt_path()}. New salt makes a separate one for this folder. "
            "The shared salt is only for tokens made without a private one."
        ))

    @on(Button.Pressed, "#new-salt")
    def offer_new_salt(self) -> None:
        env = Path(".env").resolve()
        self.new_salt = b""
        try:
            if os.environ.get(SALT_NAME):
                raise WavencError(f"{SALT_NAME} is set and would be used instead of .env. Unset it first.")
            check_env_has_no_salt(env)
        except (WavencError, OSError) as e:
            self.show_salt_info(e, error=True)
            return
        self.new_salt = secrets.token_bytes(SALT_BYTES)
        self.show_salt_info(
            f"New salt ready, not in use yet. Save it to {env}? It is used whenever you start wavenc in that "
            "folder. Anything encrypted with another salt still needs that one." + self.git_warning(env)
        )

    @on(Button.Pressed, "#discard-salt")
    def discard_new_salt(self) -> None:
        self.new_salt = b""
        self.show_salt_info()

    @on(Button.Pressed, "#save-salt")
    def save_new_salt(self) -> None:
        env, salt, self.new_salt = Path(".env").resolve(), self.new_salt, b""
        if not salt:
            return
        try:
            append_env_salt(env, salt)
        except (WavencError, OSError) as e:
            self.show_salt_info(e, error=True)
            return
        self.salt_labels[salt] = "from .env"
        self.query_one("#shared-salt", Checkbox).value = False
        self.query_one("#salt", Input).value = salt.hex()
        self.show_salt_info(
            f"Saved to {env} and in use. Back it up with your key: losing either loses your names." + self.git_warning(env)
        )

    @staticmethod
    def git_warning(env: Path) -> str:
        return "\nWarning: git does not ignore this file: add .env to .gitignore." if git_would_publish(env) else ""

    # --- Encrypt and Decrypt tabs: results follow the typing ---

    @on(Input.Changed, "#key, #salt")
    @on(Checkbox.Changed, "#shared-salt")
    def key_changed(self) -> None:
        self.ready = None
        self.show_salt_source()
        self.update_encrypt()
        self.update_decrypt()
        try:
            self.prepare_key(self.field("key"), self.salt())
        except WavencError:
            self.workers.cancel_group(self, "key")  # the panels already show why

    @work(group="key", exclusive=True)
    async def prepare_key(self, key: str, salt: bytes) -> None:
        # Stretching a key is slow on purpose: wait for a pause in the typing,
        # then do it off the main thread. core remembers the result.
        if key:
            await asyncio.sleep(0.25)
            await asyncio.to_thread(core.master_key, key, salt)
            self.ready = (key, salt)
            self.update_encrypt()
            self.update_decrypt()

    @on(Input.Changed, "#name")
    def update_encrypt(self) -> None:
        self.token = self.convert(
            lambda text, key, salt: encrypt(text, key, salt=salt), self.field("name"), "#token-out"
        )
        self.query_one("#encrypt-function", Static).update(plot.wave_function(self.token))

    @on(Input.Changed, "#token")
    def update_decrypt(self) -> None:
        token = self.field("token").strip()
        self.name_found = self.convert(
            lambda text, key, salt: revealed_name(text, key, salt, MAX_PLAINTEXT_BYTES), token, "#name-out"
        )
        self.query_one("#decrypt-function", Static).update(plot.wave_function(os.path.splitext(token)[0]))

    def convert(self, function, text: str, output: str) -> str:
        """Show function(text, key, salt), or what went wrong, in a panel. Returns "" on failure."""
        key, result, problem = self.field("key"), "", ""
        if text and not key:
            problem = "Enter a key first."
        elif text:
            try:
                salt = self.salt()
                if (key, salt) != self.ready:
                    self.query_one(output, Static).set_class(False, "error").update("Preparing the key...")
                    return ""
                result = function(text, key, salt)
            except (ValueError, WavencError) as e:
                problem = str(e)
        self.query_one(output, Static).set_class(bool(problem), "error").update(problem or result)
        return result

    @on(Button.Pressed, "#copy-token, #copy-name")
    def copy_result(self, event: Button.Pressed) -> None:
        what, text = ("Token", self.token) if event.button.id == "copy-token" else ("Plaintext", self.name_found)
        if text:
            self.copy_to_clipboard(text)
            self.say(f"{what} copied.")

    # --- Folder tab: preview first, then rename exactly what was previewed ---

    @on(Input.Changed, "#key, #salt, #folder")
    @on(Checkbox.Changed)
    def discard_preview(self) -> None:
        self.workers.cancel_group(self, "preview")
        self.set_plan([])

    def set_plan(self, plan: list[tuple[Path, Path]], root: Path | None = None) -> None:
        self.plan = plan
        table = self.query_one(DataTable).clear()
        for src, dst in plan:
            table.add_row(Text(str(src.relative_to(root))), Text(dst.name))  # Text: no [markup] in names
        self.query_one("#apply", Button).disabled = not plan

    @on(Button.Pressed, "#preview-hide, #preview-reveal")
    def start_preview(self, event: Button.Pressed) -> None:
        self.discard_preview()
        key, folder = self.field("key"), self.field("folder").strip()
        if not key or not folder:
            self.say("Enter a key first." if not key else "Enter a folder first.", error=True)
            return
        try:
            salt = self.salt()
        except WavencError as e:
            self.say(e, error=True)
            return
        self.revealing = event.button.id == "preview-reveal"
        hide_ext = self.query_one("#hide-ext", Checkbox).value
        if self.revealing:
            new_name = lambda name: revealed_name(name, key, salt)
        else:
            new_name = lambda name: hidden_name(name, key, hide_ext, salt)
        self.say("Working out the new names...")
        self.preview(Path(folder).expanduser(), self.query_one("#recursive", Checkbox).value, new_name)

    @work(group="preview", exclusive=True)
    async def preview(self, root: Path, recursive: bool, new_name) -> None:
        # If a setting changes meanwhile, this worker is cancelled at the await,
        # so an outdated plan can never reach the Rename button.
        try:
            plan, left = await asyncio.to_thread(
                plan_renames, root, recursive, new_name, keep=(user_salt_path(),)
            )
            exposed = [] if self.revealing else await asyncio.to_thread(unignored_env, root)
        except (WavencError, OSError) as e:
            self.say(e, error=True)
            return
        self.set_plan(plan, root)
        message = f"{len(plan)} file(s) to rename. Nothing has changed yet." if plan else "No files to rename."
        if left:
            message += f" Leaving {len(left)} salt file(s) alone."
        for path in exposed:
            message += f"\nWarning: git does not ignore {path}: add .env to .gitignore"
        self.say(message)

    @on(Button.Pressed, "#apply")
    def start_rename(self) -> None:
        plan = self.plan
        self.set_plan([])  # also blocks a second press
        if plan:
            self.rename(plan)

    @work(group="rename")
    async def rename(self, plan: list[tuple[Path, Path]]) -> None:
        self.say("Renaming...")
        try:
            await asyncio.to_thread(rename_all, plan)
        except WavencError as e:
            self.say(e, error=True)
        else:
            self.say(f"{len(plan)} file(s) renamed.")

    # --- Wave: drawn as an image and opened outside the terminal ---

    @on(Button.Pressed, "#encrypt-wave, #decrypt-wave, #row-wave")
    def action_view_wave(self) -> None:
        tab = self.query_one(TabbedContent).active
        if tab == "encrypt-tab":
            token = self.token
        elif tab == "decrypt-tab":
            token = os.path.splitext(self.field("token").strip())[0]
        elif self.plan:
            src, dst = self.plan[self.query_one(DataTable).cursor_row]
            token = os.path.splitext((src if self.revealing else dst).name)[0]
        else:
            token = ""
        if token:
            self.view_wave(token)
        else:
            self.say("Nothing to draw yet: enter a text or token, or preview a folder and pick a row.", error=True)

    @work(group="wave", exclusive=True)
    async def view_wave(self, token: str) -> None:
        self.say("Drawing the wave...")
        try:
            path = await asyncio.to_thread(plot.show, token)
        except (WavencError, OSError) as e:
            self.say(e, error=True)
        else:
            self.say(f"Wave opened in your image viewer: {path}")
