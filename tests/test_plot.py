import math
import re

import pytest

from wavenc import plot
from wavenc.core import SHARED_SALT, encrypt, samples
from wavenc.files import WavencError

TOKEN = encrypt("relatório final.pdf", "chave123", salt=SHARED_SALT)
END = len(samples(TOKEN)) + 1


def test_curve_is_pinned_at_the_ends_and_passes_through_every_sample():
    wave = samples(TOKEN)
    xs, ys = plot.string_curve(wave, steps=8)
    assert (xs[0], xs[-1]) == (0, len(wave) + 1)
    assert ys[::8] == pytest.approx([0, *wave, 0], abs=1e-6)


def test_render_writes_png(tmp_path):
    pytest.importorskip("matplotlib")
    plot.render(TOKEN, tmp_path / "w.png")
    assert (tmp_path / "w.png").read_bytes().startswith(b"\x89PNG")


@pytest.mark.parametrize("token", ["", "abcd", "não"])
def test_render_rejects_non_tokens(tmp_path, token):
    pytest.importorskip("matplotlib")
    with pytest.raises(WavencError):
        plot.render(token, tmp_path / "w.png")
    assert not list(tmp_path.iterdir())


def test_show_opens_a_new_image_each_time(monkeypatch):
    pytest.importorskip("matplotlib")
    opened = []
    monkeypatch.setattr(plot, "open_image", opened.append)
    try:
        assert [plot.show(TOKEN), plot.show(TOKEN)] == opened
        assert opened[0] != opened[1]
        assert all(p.read_bytes().startswith(b"\x89PNG") for p in opened)
    finally:
        for p in opened:
            p.unlink()


def test_wave_function_describes_the_stored_wave():
    formula, where = plot.wave_function(TOKEN).split("\n")
    assert formula.startswith("y(x) = ") and f"πx/{END}" in where
    # Evaluate the text itself: "− 12·sin 3θ" -> "- 12*math.sin(3*t)"
    code = re.sub(r"·sin (\d+)θ", r"*math.sin(\1*t)", formula.removeprefix("y(x) = ").replace("−", "-"))
    for x, y in enumerate(samples(TOKEN), 1):
        assert eval(code, {"math": math, "t": math.pi * x / END}) == pytest.approx(y, abs=0.05 * END)  # shown with 1 decimal


@pytest.mark.parametrize("token", ["", "abcd", "não"])
def test_wave_function_is_empty_for_non_tokens(token):
    assert plot.wave_function(token) == ""
