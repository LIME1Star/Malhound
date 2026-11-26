// Inline SVG icon set: one consistent stroke style, 16px grid.
// No emoji, no external icon font - desktop-grade chrome needs vectors.
import React from "react";

export type IconName =
  | "home"
  | "binary"
  | "disasm"
  | "graph"
  | "runtime"
  | "behavior"
  | "evidence"
  | "report"
  | "search"
  | "export"
  | "refresh"
  | "chevron"
  | "shield"
  | "play"
  | "layers"
  | "type";

const PATHS: Record<IconName, React.ReactNode> = {
  home: (
    <>
      <path d="M3 7.5 8 3l5 4.5" />
      <path d="M4.5 6.8V13h7V6.8" />
    </>
  ),
  binary: (
    <>
      <rect x="3.5" y="2.5" width="9" height="11" rx="1.5" />
      <path d="M6 6h4M6 8.5h4M6 11h2.5" />
    </>
  ),
  disasm: (
    <>
      <path d="M3.5 4.5h9M3.5 8h6M3.5 11.5h7.5" />
      <path d="M11 11.5l2.5 0M12 13.5h1.5" opacity=".6" />
    </>
  ),
  graph: (
    <>
      <rect x="5" y="2.5" width="6" height="3" rx="1" />
      <rect x="2.5" y="10.5" width="5" height="3" rx="1" />
      <rect x="8.5" y="10.5" width="5" height="3" rx="1" />
      <path d="M7 5.5 5 10.5M9 5.5l2 5" />
    </>
  ),
  runtime: (
    <>
      <path d="M8 2.5 3.5 4.5v3c0 3 2 5 4.5 6 2.5-1 4.5-3 4.5-6v-3L8 2.5Z" />
      <path d="m6 8 1.5 1.5L10.5 6.5" />
    </>
  ),
  behavior: (
    <>
      <path d="M2.5 8h2l1.5-3.5L8.5 12l1.5-4h3.5" />
    </>
  ),
  evidence: (
    <>
      <circle cx="7" cy="7" r="4" />
      <path d="m10 10 3.5 3.5" />
    </>
  ),
  report: (
    <>
      <path d="M4.5 2.5h5L12 5v8.5h-7.5v-11Z" />
      <path d="M9.5 2.5V5H12" />
      <path d="M6 8h4M6 10.5h4" />
    </>
  ),
  search: (
    <>
      <circle cx="7" cy="7" r="4" />
      <path d="m10 10 3.5 3.5" />
    </>
  ),
  export: (
    <>
      <path d="M8 2.5v7M5.5 7 8 9.5 10.5 7" />
      <path d="M3.5 11.5v2h9v-2" />
    </>
  ),
  refresh: (
    <>
      <path d="M13 8A5 5 0 1 0 12 11" />
      <path d="M13 4.5V8h-3.5" />
    </>
  ),
  chevron: <path d="m6 4 4 4-4 4" />,
  play: <path d="M6 4l8 5-8 5z" fill="currentColor" stroke="none" />,
  layers: (
    <>
      <path d="M8 3l6 3-6 3-6-3z" />
      <path d="M3 9.5l5 2.5 5-2.5" />
    </>
  ),
  type: (
    <>
      <path d="M4 5h10M9 5v8M6.5 13h5" />
    </>
  ),
  shield: (
    <>
      <path d="M8 2.5 3.5 4.5v3c0 3 2 5 4.5 6 2.5-1 4.5-3 4.5-6v-3L8 2.5Z" />
    </>
  ),
};

export function Icon({ name, size = 16 }: { name: IconName; size?: number }) {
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
    >
      {PATHS[name]}
    </svg>
  );
}
