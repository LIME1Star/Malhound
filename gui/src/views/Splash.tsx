// Launch animation. Plays once when the app starts, about 2.1 s, skippable
// (click, Esc, Space or Enter), skipped entirely when the OS asks for
// reduced motion. Pure CSS animation (opacity, stroke-dashoffset,
// transform), no per-frame JS. Colours come from the theme tokens.
//
// The wolf mark is a raster image, so "drawing" it means tracing: the
// outline paths below were traced once from logo-mark-t.png (contours of
// its alpha and light/mid-tone regions, simplified). The strokes draw in
// sequence, then the real artwork fades in over them.
import React, { useCallback, useEffect, useState } from "react";
import planet from "../assets/planet.png";
import logoMarkT from "../assets/logo-mark-t.png";

const VIEW = "0 0 267 311";
const SIL = [
  "M125 306 L102 238 L94 203 L118 158 L135 182 L144 188 L152 188 L153 186 L148 186 L144 181 L138 164 L148 120 L151 116 L168 112 L179 110 L186 112 L177 104 L147 88 L136 86 L138 61 L135 22 L96 98 L88 127 L109 116 L112 116 L110 120 L91 142 L50 175 L64 205 L88 270 L-0 208 L-0 180 L84 67 L138 4 L140 23 L142 23 L142 50 L164 20 L164 74 L204 100 L210 109 L210 126 L259 156 L264 164 L244 196 L230 202 L207 202 L171 188 L156 190 L144 199 L136 213 L134 225 L144 271 L125 306Z",
  "M250 175 L252 166 L243 160 L246 171 L250 175Z"
];
const WHITE = [
  "M85 266 L35 228 L1 208 L-0 183 L80 77 L138 6 L142 54 L163 22 L164 76 L189 90 L204 103 L208 111 L208 126 L210 128 L256 158 L240 160 L244 173 L252 181 L240 196 L230 200 L206 200 L179 188 L149 184 L146 181 L140 166 L140 157 L150 120 L173 112 L186 114 L186 111 L178 104 L138 83 L138 39 L135 16 L94 101 L86 130 L108 119 L87 142 L48 175 L74 232 L85 266Z",
  "M186 130 L186 121 L182 118 L164 120 L176 128 L186 130Z"
];
const GREY = [
  "M125 304 L96 206 L119 160 L133 182 L143 190 L152 191 L140 203 L136 213 L134 228 L142 274 L125 304Z",
  "M255 176 L252 176 L254 165 L243 160 L241 166 L242 158 L256 158 L255 154 L262 161 L255 176Z",
  "M226 202 L211 202 L200 199 L224 202 L244 194 L241 198 L226 202Z",
  "M185 192 L174 188 L148 186 L144 180 L149 184 L171 186 L185 192Z",
  "M142 54 L141 28 L142 51 L144 51 L142 54Z"
];

const WORD = "MALHOUND".split("");
const TOTAL_MS = 2150;
const SKIP_FADE_MS = 160;

export function Splash() {
  const reduce =
    typeof window !== "undefined" &&
    window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
  const [phase, setPhase] = useState<"play" | "out" | "gone">(
    reduce ? "gone" : "play"
  );

  const skip = useCallback(() => {
    setPhase((p) => (p === "play" ? "out" : p));
  }, []);

  useEffect(() => {
    if (phase === "gone") return;
    const t =
      phase === "play"
        ? window.setTimeout(() => setPhase("gone"), TOTAL_MS)
        : window.setTimeout(() => setPhase("gone"), SKIP_FADE_MS);
    return () => window.clearTimeout(t);
  }, [phase]);

  useEffect(() => {
    if (phase !== "play") return;
    const onKey = (e: KeyboardEvent) => {
      if (["Escape", " ", "Enter"].includes(e.key)) skip();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [phase, skip]);

  if (phase === "gone") return null;
  return (
    <div
      className={"splash" + (phase === "out" ? " splash-out" : "")}
      onClick={skip}
      role="presentation"
      aria-hidden="true"
    >
      <img src={planet} alt="" className="splash-planet" />
      <div className="splash-stage">
        <div className="splash-mark">
          <svg viewBox={VIEW} className="splash-strokes">
            {SIL.map((d, i) => (
              <path key={"s" + i} d={d} pathLength={1} className="sp-sil" />
            ))}
            {WHITE.map((d, i) => (
              <path key={"w" + i} d={d} pathLength={1} className="sp-white" />
            ))}
            {GREY.map((d, i) => (
              <path key={"g" + i} d={d} pathLength={1} className="sp-grey" />
            ))}
          </svg>
          <img src={logoMarkT} alt="" className="splash-art" />
        </div>
        <div className="splash-word">
          {WORD.map((c, i) => (
            <span key={i} style={{ ["--i" as any]: i }}>
              {c}
            </span>
          ))}
        </div>
        <div className="splash-tag">
          Malware reverse engineering &amp; behavioral analysis
        </div>
      </div>
      <div className="splash-line" />
      <div className="splash-skip">click or press Esc to skip</div>
    </div>
  );
}
