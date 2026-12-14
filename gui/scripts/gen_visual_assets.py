#!/usr/bin/env python3
"""Generate src/generated/visual-assets.ts from the visual asset pack.

The pack in src/assets/visual-pack/ is the source of truth: 25 icons per
theme, six evidence badges at three sizes per theme, and five Lottie
compositions with their reduced-motion counterparts. The app needs them as
inline SVG so an icon inherits the theme's ink through `currentColor`
instead of shipping a second raster or an <img> that cannot be recoloured.

Two rules this script enforces rather than leaves to hand-editing:

  * the light and dark icon files must be the same geometry with a different
    ink colour, otherwise one theme would silently differ from the other;
  * every pack colour is replaced by `currentColor`, so the SVG cannot carry
    a hard-coded hue that ignores the app's theme tokens.

Run after changing anything under src/assets/visual-pack/:

    python3 scripts/gen_visual_assets.py

The output is committed; the build does not need Python.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

GUI = Path(__file__).resolve().parents[1]
PACK = GUI / "src" / "assets" / "visual-pack"
OUT = GUI / "src" / "generated" / "visual-assets.ts"

STATES = ["observed", "inferred", "unknown", "proposed", "confirmed", "rejected"]
SIZES = [16, 20, 24]

# Colours the pack uses for ink: the two theme inks on icons, and the six
# state hues on badges. Each becomes currentColor.
INK = {"#0d1014", "#c3cbd3", "#e4e8eb"}
STATE_HUE = {"#6397c5", "#c28d43", "#62707d", "#579a79", "#b45f56"}

INNER = re.compile(r"<svg[^>]*>(.*)</svg>", re.S)


def inner(svg_text: str) -> str:
    m = INNER.search(svg_text.strip())
    if not m:
        raise SystemExit("not an svg: " + svg_text[:80])
    body = m.group(1).strip()
    return body


def recolour(body: str, hues: set[str]) -> str:
    for hue in hues:
        body = body.replace(hue, "currentColor")
    left = re.findall(r'#[0-9a-fA-F]{6}', body)
    if left:
        raise SystemExit("unmapped colour in pack geometry: " + ", ".join(sorted(set(left))))
    return body


def icon_geometry() -> dict[str, str]:
    light = sorted((PACK / "icons" / "light").glob("mh-icon-*.svg"))
    if not light:
        raise SystemExit("no icons in the pack")
    out: dict[str, str] = {}
    for lf in light:
        name = lf.name[len("mh-icon-"):-len(".svg")]
        df = PACK / "icons" / "dark" / lf.name
        if not df.exists():
            raise SystemExit(f"{lf.name}: no dark counterpart")
        lbody = recolour(inner(lf.read_text()), INK)
        dbody = recolour(inner(df.read_text()), INK)
        if lbody != dbody:
            raise SystemExit(f"{lf.name}: light and dark geometry differ")
        out[name] = lbody
    return out


def badge_geometry() -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for state in STATES:
        out[state] = {}
        for size in SIZES:
            name = f"mh-badge-{state}-{size}.svg"
            lf = PACK / "badges" / "light" / name
            df = PACK / "badges" / "dark" / name
            if not lf.exists() or not df.exists():
                raise SystemExit(f"missing badge {name}")
            lbody = recolour(inner(lf.read_text()), STATE_HUE | INK)
            dbody = recolour(inner(df.read_text()), STATE_HUE | INK)
            # The only theme-dependent badge is `proposed`, whose ink is the
            # theme's own text colour; both themes must still draw the same
            # shape, so geometry is compared with the ink already folded out.
            if lbody != dbody:
                raise SystemExit(f"{name}: light and dark geometry differ")
            out[state][str(size)] = lbody
    return out


def motion_data() -> dict[str, dict[str, object]]:
    out: dict[str, dict[str, object]] = {}
    for f in sorted((PACK / "motion").glob("mh-motion-*.json")):
        name = f.name[len("mh-motion-"):-len(".json")]
        reduced = PACK / "motion" / "reduced" / f"mh-motion-{name}-reduced.json"
        if not reduced.exists():
            raise SystemExit(f"{f.name}: no reduced-motion counterpart")
        out[name] = {
            "full": json.loads(f.read_text()),
            "reduced": json.loads(reduced.read_text()),
        }
    return out


def ts(value: object, indent: int = 0) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False)


def main() -> int:
    icons = icon_geometry()
    badges = badge_geometry()
    motion = motion_data()
    parts = [
        "// GENERATED FILE - do not edit. Regenerate with:",
        "//   cd gui && python3 scripts/gen_visual_assets.py",
        "//",
        "// Source of truth: src/assets/visual-pack/ (icons, badges, motion).",
        "// Every pack colour is folded to currentColor, so an icon or badge",
        "// takes its ink from the theme tokens; light and dark files were",
        "// verified to carry identical geometry.",
        "",
        f"export const ICON_NAMES = {ts(sorted(icons))} as const;",
        "export type IconName = (typeof ICON_NAMES)[number];",
        "",
        "// Inner SVG markup, 24x24 viewBox, stroke 1.5, square caps, mitred joins.",
        "export const ICON_INNER: Record<IconName, string> = {",
    ]
    for name in sorted(icons):
        parts.append(f"  {json.dumps(name)}: {json.dumps(icons[name])},")
    parts += [
        "};",
        "",
        "export const EVIDENCE_STATES = "
        + ts(STATES).replace("\n", "\n") + " as const;",
        "export type EvidenceState = (typeof EVIDENCE_STATES)[number];",
        "export const BADGE_SIZES = [16, 20, 24] as const;",
        "export type BadgeSize = (typeof BADGE_SIZES)[number];",
        "",
        "// Inner SVG markup per state and pixel size. The box carries the",
        "// state's border pattern, the inner mark carries its glyph.",
        "export const BADGE_INNER: Record<EvidenceState, Record<BadgeSize, string>> = {",
    ]
    for state in STATES:
        parts.append(f"  {state}: {{")
        for size in SIZES:
            parts.append(f"    {size}: {json.dumps(badges[state][str(size)])},")
        parts.append("  },")
    parts += [
        "};",
        "",
        "// Lottie compositions, with the pack's one-frame reduced-motion",
        "// counterpart for each.",
        "export type MotionName = " + " | ".join(json.dumps(n) for n in sorted(motion)) + ";",
        "export const MOTION: Record<MotionName, { full: unknown; reduced: unknown }> = {",
    ]
    for name in sorted(motion):
        parts.append(f"  {json.dumps(name)}: {{")
        parts.append(f"    full: {ts(motion[name]['full'])},")
        parts.append(f"    reduced: {ts(motion[name]['reduced'])},")
        parts.append("  },")
    parts.append("};")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(parts) + "\n")
    print(f"wrote {OUT.relative_to(GUI)}: {len(icons)} icons, "
          f"{len(STATES)} states x {len(SIZES)} sizes, {len(motion)} compositions")
    return 0


if __name__ == "__main__":
    sys.exit(main())
