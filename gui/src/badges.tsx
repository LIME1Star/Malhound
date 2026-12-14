// Evidence badges, from the visual asset pack (badges/).
// Six states at 16, 20 and 24px. Each badge shows the state three ways at
// once - hue, border pattern and glyph - so it survives greyscale, colour
// blindness and a 16px row. The glyph is the pack's own geometry; the hue is
// the theme's evidence token.
import React from "react";
import {
  BADGE_INNER,
  BadgeSize,
  EvidenceState,
} from "./generated/visual-assets";
import { STATE_LABEL } from "./lib/evidence";

export type { BadgeSize, EvidenceState };

export function EvidenceBadge({
  state,
  size = 16,
  label,
  title,
}: {
  state: EvidenceState;
  size?: BadgeSize;
  label?: string;
  title?: string;
}) {
  const text = label ?? STATE_LABEL[state];
  return (
    <span
      className={`mh-badge mh-badge--${state}`}
      title={title ?? text}
      data-state={state}
    >
      <svg
        className="mh-badge__glyph"
        width={size}
        height={size}
        viewBox={`0 0 ${size} ${size}`}
        fill="none"
        aria-hidden="true"
        dangerouslySetInnerHTML={{ __html: BADGE_INNER[state][size] }}
      />
      <span className="mh-badge__label">{text}</span>
    </span>
  );
}

// The same badge inside a graph's SVG, where a React component cannot nest:
// a <g> carrying the pack geometry, positioned by the caller.
export function EvidenceBadgeSvg({
  state,
  x,
  y,
  size = 16,
}: {
  state: EvidenceState;
  x: number;
  y: number;
  size?: BadgeSize;
}) {
  return (
    <g
      className={`mh-badge-svg mh-badge-svg--${state}`}
      transform={`translate(${x},${y})`}
      data-state={state}
    >
      <title>{STATE_LABEL[state]}</title>
      <g dangerouslySetInnerHTML={{ __html: BADGE_INNER[state][size] }} />
    </g>
  );
}
