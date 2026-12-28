"""Draw the wave stored in a token as a PNG. Needs matplotlib. No key involved."""
import math
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from .core import _analyze, samples
from .files import WavencError


def string_curve(wave: list[float], steps: int = 16) -> tuple[list[float], list[float]]:
    """The whole string, not just the samples: `steps` points per gap, ends included.

    The samples fix the L harmonic amplitudes, and those fix the shape at every
    position x, so this is the real string and not a smoothing guess:

        y(x) = sum_{n=1..L} a_n * sin(n*pi*x / (L+1)),   0 <= x <= L+1
    """
    amps = _analyze(wave)
    end = len(wave) + 1
    xs = [i / steps for i in range(end * steps + 1)]
    ys = [sum(a * math.sin(n * math.pi * x / end) for n, a in enumerate(amps, 1)) for x in xs]
    return xs, ys


def wave_function(token: str) -> str:
    """The wave written out as a formula, or "" if the text is not a token.

    No key needed, but these are the amplitudes after mixing by the secret
    phases, not the bytes of the plaintext. Rounded to 1 decimal.
    """
    try:
        amps = [round(a, 1) for a in _analyze(samples(token))]
    except ValueError:
        return ""
    if not amps:
        return ""
    terms = " ".join(f"{'−' if a < 0 else '+'} {abs(a)}·sin {n}θ" for n, a in enumerate(amps, 1) if a)
    end = len(amps) + 1
    return f"y(x) = {terms.removeprefix('+ ') or '0'}\nwhere θ = πx/{end}, for x from 0 to {end}"


def render(token: str, output: Path) -> None:
    try:
        from matplotlib.figure import Figure
    except ImportError:
        raise WavencError("drawing the wave needs matplotlib: pip install matplotlib") from None
    try:
        wave = samples(token)
    except ValueError:
        raise WavencError(f"not a wavenc token: {token!r}") from None
    if not wave:
        raise WavencError("the token is empty")

    ink, muted, blue = "#191919", "#666666", "#257de0"
    end = len(wave) + 1
    size = 8 if len(wave) <= 40 else 5  # keep the dots apart on long texts
    fig = Figure(figsize=(10, 4.5), layout="constrained")
    ax = fig.add_subplot()
    ax.axhline(0, color="#d9d9d9", linewidth=1, zorder=0)
    ax.plot(*string_curve(wave), color=blue, linewidth=2)
    ax.plot(range(1, end), wave, "o", color=blue, markersize=size, markeredgecolor="white", markeredgewidth=size / 5)
    ax.plot([0, end], [0, 0], "s", color=muted, markersize=8, clip_on=False, zorder=3)
    ax.set_title(f"Standing wave stored in the token ({len(wave)} samples)", loc="left", color=ink)
    ax.set_xlabel("Position along the string (dots: stored samples, squares: fixed ends)", color=muted)
    ax.set_ylabel("Displacement", color=muted)
    ax.set_xlim(0, end)
    ax.xaxis.get_major_locator().set_params(integer=True)
    ax.tick_params(colors=muted, length=0, pad=10)
    ax.spines[:].set_visible(False)
    fig.savefig(output, format="png", dpi=150)


def open_image(path: Path) -> None:
    """Open a file in the system's default viewer, outside the terminal."""
    if sys.platform == "win32":
        os.startfile(path)
    else:
        opener = "open" if sys.platform == "darwin" else "xdg-open"
        subprocess.Popen([opener, path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def show(token: str) -> Path:
    """Render to a new temporary PNG and open it, so several waves can be compared."""
    fd, name = tempfile.mkstemp(prefix="wavenc-", suffix=".png")
    os.close(fd)
    path = Path(name)
    try:
        render(token, path)
    except Exception:
        path.unlink()
        raise
    open_image(path)
    return path
