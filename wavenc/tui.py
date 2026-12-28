"""Terminal app for wavenc. Needs textual."""
import asyncio
import os
from pathlib import Path

from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.widgets import Button, Checkbox, DataTable, Footer, Input, Static, TabbedContent, TabPane

from . import core, plot
from .core import decrypt, encrypt
from .files import WavencError, hidden_name, plan_renames, rename_all, revealed_name


class WavencApp(App):
    TITLE = "wavenc"
    CSS = """
    Input, .panel { border-title-color: $text-muted; }
    .panel { height: auto; min-height: 3; border: round $surface-lighten-2; padding: 0 1; }
    .function { height: 1fr; }
    .panel.error, #status.error { color: $text-error; }
    TabbedContent, ContentSwitcher, TabPane { height: 1fr; padding: 0; }
    Horizontal { height: 3; }
    Horizontal Button { margin-right: 1; min-width: 12; }
    DataTable { height: 1fr; }
    #status { height: 2; padding: 0 1; }
    """
    BINDINGS = [("ctrl+o", "view_wave", "View wave"), ("ctrl+q", "quit", "Quit")]

    def __init__(self):
        super().__init__()
        self.ready_key = ""  # the key that is prepared and can be used without a pause
        self.token = ""  # result of the Encrypt tab, "" if there is none
        self.name_found = ""  # result of the Decrypt tab, "" if there is none
        self.plan: list[tuple[Path, Path]] = []
        self.revealing = False

    def compose(self) -> ComposeResult:
        # The key is shown on purpose: a typo in a hidden key would lose the names.
        yield self._input("key", "Key", "used for everything below")
        with TabbedContent():
            with TabPane("Encrypt", id="encrypt-tab"):
                yield self._input("name", "Name", "type a file name")
                yield self._panel("token-out", "Token")
                yield self._function("encrypt-function")
                with Horizontal():
                    yield Button("Copy token", id="copy-token")
                    yield Button("View wave", id="encrypt-wave")
            with TabPane("Decrypt", id="decrypt-tab"):
                yield self._input("token", "Token", "paste a token")
                yield self._panel("name-out", "Name")
                yield self._function("decrypt-function")
                with Horizontal():
                    yield Button("Copy name", id="copy-name")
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
        yield Static(id="status", markup=False)
        yield Footer()

    @staticmethod
    def _input(id: str, title: str, hint: str) -> Input:
        field = Input(id=id, placeholder=hint)
        field.border_title = title
        return field

    @staticmethod
    def _panel(id: str, title: str) -> Static:
        panel = Static(id=id, classes="panel", markup=False)
        panel.border_title = title
        return panel

    @staticmethod
    def _function(id: str) -> VerticalScroll:
        box = VerticalScroll(Static(id=id, markup=False), classes="panel function")
        box.border_title = "Wave function"
        return box

    def on_mount(self) -> None:
        self.query_one(DataTable).add_columns("Old name", "New name")
        self.say("NOT SECURE, experimental. Enter a key to start.")

    def say(self, message: object, error: bool = False) -> None:
        self.query_one("#status", Static).set_class(error, "error").update(str(message))

    def field(self, id: str) -> str:
        return self.query_one(f"#{id}", Input).value

    # --- Encrypt and Decrypt tabs: results follow the typing ---

    @on(Input.Changed, "#key")
    def key_changed(self) -> None:
        self.ready_key = ""
        self.update_encrypt()
        self.update_decrypt()
        self.prepare_key(self.field("key"))

    @work(group="key", exclusive=True)
    async def prepare_key(self, key: str) -> None:
        # Stretching a key is slow on purpose: wait for a pause in the typing,
        # then do it off the main thread. core remembers the result.
        if key:
            await asyncio.sleep(0.25)
            await asyncio.to_thread(core.master_key, key)
            self.ready_key = key
            self.update_encrypt()
            self.update_decrypt()

    @on(Input.Changed, "#name")
    def update_encrypt(self) -> None:
        self.token = self.convert(encrypt, self.field("name"), "#token-out")
        self.query_one("#encrypt-function", Static).update(plot.wave_function(self.token))

    @on(Input.Changed, "#token")
    def update_decrypt(self) -> None:
        token = self.field("token").strip()
        self.name_found = self.convert(decrypt, token, "#name-out")
        self.query_one("#decrypt-function", Static).update(plot.wave_function(token))

    def convert(self, function, text: str, output: str) -> str:
        """Show function(text, key), or what went wrong, in a panel. Returns "" on failure."""
        key, result, problem = self.field("key"), "", ""
        if text and not key:
            problem = "Enter a key first."
        elif text and key != self.ready_key:
            self.query_one(output, Static).set_class(False, "error").update("Preparing the key...")
            return ""
        elif text:
            try:
                result = function(text, key)
            except ValueError as e:
                problem = str(e)
        self.query_one(output, Static).set_class(bool(problem), "error").update(problem or result)
        return result

    @on(Button.Pressed, "#copy-token, #copy-name")
    def copy_result(self, event: Button.Pressed) -> None:
        what, text = ("Token", self.token) if event.button.id == "copy-token" else ("Name", self.name_found)
        if text:
            self.copy_to_clipboard(text)
            self.say(f"{what} copied.")

    # --- Folder tab: preview first, then rename exactly what was previewed ---

    @on(Input.Changed, "#key, #folder")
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
        self.revealing = event.button.id == "preview-reveal"
        hide_ext = self.query_one("#hide-ext", Checkbox).value
        if self.revealing:
            new_name = lambda name: revealed_name(name, key)
        else:
            new_name = lambda name: hidden_name(name, key, hide_ext)
        self.say("Working out the new names...")
        self.preview(Path(folder).expanduser(), self.query_one("#recursive", Checkbox).value, new_name)

    @work(group="preview", exclusive=True)
    async def preview(self, root: Path, recursive: bool, new_name) -> None:
        # If a setting changes meanwhile, this worker is cancelled at the await,
        # so an outdated plan can never reach the Rename button.
        try:
            plan = await asyncio.to_thread(plan_renames, root, recursive, new_name)
        except (WavencError, OSError) as e:
            self.say(e, error=True)
            return
        self.set_plan(plan, root)
        self.say(f"{len(plan)} file(s) to rename. Nothing has changed yet." if plan else "No files in this folder.")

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
            token = self.field("token").strip()
        elif self.plan:
            src, dst = self.plan[self.query_one(DataTable).cursor_row]
            token = os.path.splitext((src if self.revealing else dst).name)[0]
        else:
            token = ""
        if token:
            self.view_wave(token)
        else:
            self.say("Nothing to draw yet: enter a name or token, or preview a folder and pick a row.", error=True)

    @work(group="wave", exclusive=True)
    async def view_wave(self, token: str) -> None:
        self.say("Drawing the wave...")
        try:
            path = await asyncio.to_thread(plot.show, token)
        except (WavencError, OSError) as e:
            self.say(e, error=True)
        else:
            self.say(f"Wave opened in your image viewer: {path}")
