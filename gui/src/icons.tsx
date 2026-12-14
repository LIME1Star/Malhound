// Inline SVG icon set, from the visual asset pack (icons/).
// 24x24 viewBox, 1.5px stroke, square caps, mitred joins; the ink comes from
// currentColor so one geometry serves both themes (the pack's light and dark
// files are the same drawing with a different ink colour, which
// scripts/gen_visual_assets.py checks on every regeneration).
import React from "react";
import { ICON_INNER, IconName } from "./generated/visual-assets";

export type { IconName };

// The pack covers 25 workspace and utility icons but no disclosure caret, so
// the row chevron stays a local 16px glyph rather than borrowing a
// wrong-meaning icon (expand/collapse are corner arrows, not carets).
export type AppIconName = IconName | "chevron";

const CHEVRON = <path d="m6 4 4 4-4 4" />;

export function Icon({
  name,
  size = 16,
  className,
}: {
  name: AppIconName;
  size?: number;
  className?: string;
}) {
  if (name === "chevron") {
    return (
      <svg
        width={size}
        height={size}
        viewBox="0 0 16 16"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.3"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
        className={className}
      >
        {CHEVRON}
      </svg>
    );
  }
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="square"
      strokeLinejoin="miter"
      aria-hidden="true"
      className={className}
      dangerouslySetInnerHTML={{ __html: ICON_INNER[name] }}
    />
  );
}
