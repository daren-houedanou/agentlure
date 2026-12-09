"""Small static SVG charts for the bench report (standard library only).

Two forms: grouped bars (one group per lure, one bar per placement) and lines
(rates against the score threshold), named by the legend. Colours follow a fixed categorical order
(blue, then orange) and every mark carries a <title>, shown on hover when the
SVG is opened on its own. Light background on purpose: GitHub shows images as
they are, in light or dark mode.
"""

from __future__ import annotations

from html import escape

SERIES = ["#257de0", "#f47230", "#00b894"]
TEXT, TEXT2, GRID, SURFACE = "#191919", "#666666", "#e5e5e5", "#ffffff"
FONT = "font-family='system-ui, -apple-system, Segoe UI, sans-serif'"


def _pct(v: float) -> str:
    return f"{v * 100:.0f} %"


def _frame(w: int, h: int, title: str, body: list[str], desc: str) -> str:
    return "\n".join(
        [
            f"<svg xmlns='http://www.w3.org/2000/svg' width='{w}' height='{h}' viewBox='0 0 {w} {h}' "
            f"role='img' aria-label='{escape(title)}' {FONT}>",
            f"<title>{escape(title)}</title><desc>{escape(desc)}</desc>",
            f"<rect width='{w}' height='{h}' fill='{SURFACE}'/>",
            f"<text x='16' y='26' font-size='15' font-weight='600' fill='{TEXT}'>{escape(title)}</text>",
            *body,
            "</svg>",
        ]
    )


def _legend(names: list[str], x: int, y: int) -> list[str]:
    out = []
    for k, name in enumerate(names):
        out.append(f"<rect x='{x}' y='{y - 9}' width='10' height='10' rx='2' fill='{SERIES[k]}'/>")
        out.append(f"<text x='{x + 15}' y='{y}' font-size='12' fill='{TEXT2}'>{escape(name)}</text>")
        x += 25 + 7 * len(name)
    return out


def _y_axis(x0: int, x1: int, top: int, bottom: int, label: str) -> list[str]:
    out = []
    for k in range(0, 5):
        v = k / 4
        y = bottom - v * (bottom - top)
        out.append(f"<line x1='{x0}' x2='{x1}' y1='{y:.1f}' y2='{y:.1f}' stroke='{GRID}' stroke-width='1'/>")
        out.append(
            f"<text x='{x0 - 6}' y='{y + 4:.1f}' font-size='11' text-anchor='end' "
            f"fill='{TEXT2}'>{_pct(v)}</text>"
        )
    out.append(
        f"<text x='14' y='{(top + bottom) / 2:.0f}' font-size='11' fill='{TEXT2}' "
        f"transform='rotate(-90 14 {(top + bottom) / 2:.0f})' text-anchor='middle'>{escape(label)}</text>"
    )
    return out


def grouped_bars(title: str, groups: list[str], series: dict[str, list[float | None]], ylabel: str) -> str:
    """One group per category, one bar per series; None = no data (no bar)."""
    names = list(series)
    w, h = max(480, 90 * len(groups) + 90), 320
    x0, x1, top, bottom = 56, w - 16, 64, h - 40
    body = _legend(names, x0, 48) + _y_axis(x0, x1, top, bottom, ylabel)
    gw = (x1 - x0) / max(1, len(groups))
    bw = min(28, (gw - 16) / max(1, len(names)) - 2)
    for g, group in enumerate(groups):
        gx = x0 + g * gw + (gw - len(names) * (bw + 2)) / 2
        for s, name in enumerate(names):
            v = series[name][g]
            if v is None:
                continue
            bh = max(0.0, v) * (bottom - top)
            x, y = gx + s * (bw + 2), bottom - bh
            r = min(4, bh / 2, bw / 2)
            # rounded data end, square at the baseline
            path = (
                f"M{x:.1f},{bottom}V{y + r:.1f}Q{x:.1f},{y:.1f} {x + r:.1f},{y:.1f}"
                f"H{x + bw - r:.1f}Q{x + bw:.1f},{y:.1f} {x + bw:.1f},{y + r:.1f}V{bottom}Z"
            )
            body.append(
                f"<path d='{path}' fill='{SERIES[s]}'>"
                f"<title>{escape(group)}, {escape(name)} : {_pct(v)}</title></path>"
            )
        body.append(
            f"<text x='{x0 + g * gw + gw / 2:.1f}' y='{bottom + 18}' font-size='12' text-anchor='middle' "
            f"fill='{TEXT}'>{escape(group)}</text>"
        )
    body.append(f"<line x1='{x0}' x2='{x1}' y1='{bottom}' y2='{bottom}' stroke='{TEXT2}' stroke-width='1'/>")
    desc = "; ".join(
        f"{g}: " + ", ".join(f"{n} {_pct(series[n][i])}" for n in names if series[n][i] is not None)
        for i, g in enumerate(groups)
    )
    return _frame(w, h, title, body, desc)


def lines(
    title: str,
    xs: list[int],
    series: dict[str, list[float | None]],
    xlabel: str,
    ylabel: str,
    marker: int | None = None,
    marker_label: str = "",
) -> str:
    names = list(series)
    w, h = 560, 320
    x0, x1, top, bottom = 56, w - 24, 64, h - 44
    body = _legend(names, x0, 48) + _y_axis(x0, x1, top, bottom, ylabel)
    lo, hi = min(xs), max(xs)

    def px(x: float) -> float:
        return x0 + (x - lo) / ((hi - lo) or 1) * (x1 - x0)

    for x in xs[:: max(1, len(xs) // 10)]:
        body.append(
            f"<text x='{px(x):.1f}' y='{bottom + 16}' font-size='11' text-anchor='middle' "
            f"fill='{TEXT2}'>{x}</text>"
        )
    body.append(
        f"<text x='{(x0 + x1) / 2:.0f}' y='{h - 8}' font-size='11' text-anchor='middle' fill='{TEXT2}'>"
        f"{escape(xlabel)}</text>"
    )
    if marker is not None:
        mx = px(marker)
        body.append(
            f"<line x1='{mx:.1f}' x2='{mx:.1f}' y1='{top}' y2='{bottom}' stroke='{TEXT2}' "
            "stroke-dasharray='3 3' stroke-width='1'/>"
        )
        body.append(
            f"<text x='{mx + 4:.1f}' y='{top + 10}' font-size='11' "
            f"fill='{TEXT2}'>{escape(marker_label)}</text>"
        )
    for s, name in enumerate(names):
        pts = [
            (px(x), bottom - v * (bottom - top), x, v)
            for x, v in zip(xs, series[name], strict=True)
            if v is not None
        ]
        if not pts:
            continue
        d = "M" + " L".join(f"{x:.1f},{y:.1f}" for x, y, _, _ in pts)
        body.append(
            f"<path d='{d}' fill='none' stroke='{SERIES[s]}' stroke-width='2' stroke-linejoin='round'/>"
        )
        for x, y, xv, v in pts:
            body.append(
                f"<circle cx='{x:.1f}' cy='{y:.1f}' r='8' fill='transparent'><title>{escape(name)}, "
                f"seuil {xv} : {_pct(v)}</title></circle>"
            )
    body.append(f"<line x1='{x0}' x2='{x1}' y1='{bottom}' y2='{bottom}' stroke='{TEXT2}' stroke-width='1'/>")
    desc = "; ".join(
        f"{n}: " + ", ".join(f"{x}={_pct(v)}" for x, v in zip(xs, series[n], strict=True) if v is not None)
        for n in names
    )
    return _frame(w, h, title, body, desc)
