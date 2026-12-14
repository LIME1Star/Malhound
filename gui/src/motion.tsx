// Motion, from the visual asset pack (motion/).
// The five supplied compositions play through lottie-web with the pack's own
// timings; the in-place primitives (node focus, panel change, theme
// interpolation, launch) are CSS in motion.css.
//
// Reduced motion uses the pack's one-frame counterpart for each composition
// instead of a shortened version of the animation, and never substitutes a
// pulse or shimmer.
import React, { useEffect, useRef } from "react";
import lottie, { AnimationItem } from "lottie-web/build/player/lottie_light";
import { MOTION, MotionName } from "./generated/visual-assets";

export type { MotionName };

// The pack's reduced-motion files are single-frame stills written with
// op = 1, ip = 0. lottie-web builds an empty timeline from that (every path
// comes out with no `d`), so the still renders as nothing. Widening the end
// frame by one draws the frame the file actually contains, without adding
// any motion. Verified against all five reduced files.
function stillFrame(data: any): any {
  const d = JSON.parse(JSON.stringify(data));
  if (typeof d.ip === "number" && typeof d.op === "number" && d.op <= d.ip + 1) {
    d.op = d.ip + 2;
  }
  // A second defect in the same files: positions are written as an animated
  // property with a single keyframe ({a:1, k:[{t:0,s:[x,y,0]}]}). lottie
  // resolves that to -999999 and hides the layer, so the endpoint marker
  // disappears. One keyframe is a constant value, so flatten every such
  // property to its static form. Nothing here changes what is drawn, only
  // how the file says it.
  const flatten = (node: any) => {
    if (Array.isArray(node)) {
      node.forEach(flatten);
      return;
    }
    if (!node || typeof node !== "object") return;
    if (node.a === 1 && Array.isArray(node.k) && node.k.length === 1) {
      const only = node.k[0];
      if (only && typeof only === "object" && only.s !== undefined) {
        node.a = 0;
        node.k = only.s;
      }
    }
    Object.values(node).forEach(flatten);
  };
  flatten(d.layers ?? []);
  return d;
}

export function prefersReducedMotion(): boolean {
  return (
    typeof window !== "undefined" &&
    !!window.matchMedia?.("(prefers-reduced-motion: reduce)").matches
  );
}

export function LottieMotion({
  name,
  width = 120,
  height = 40,
  loop,
  label,
  replayKey,
}: {
  name: MotionName;
  width?: number;
  height?: number;
  loop?: boolean;
  label: string;
  // Change this to play a one-shot composition again (a new detail arriving).
  replayKey?: string | number;
}) {
  const host = useRef<HTMLSpanElement>(null);
  const reduce = prefersReducedMotion();
  const loops = loop ?? !reduce;

  useEffect(() => {
    const el = host.current;
    if (!el) return;
    let anim: AnimationItem | null = null;
    try {
      anim = lottie.loadAnimation({
        container: el,
        renderer: "svg",
        loop: loops,
        autoplay: true,
        // lottie-web mutates the animation data it is handed, so each mount
        // gets its own copy of the generated object.
        animationData: reduce
          ? stillFrame(MOTION[name].reduced)
          : JSON.parse(JSON.stringify(MOTION[name].full)),
      });
    } catch {
      // A composition that fails to load leaves an empty, labelled box; it
      // never blocks the interface or falls back to a spinner.
    }
    return () => {
      anim?.destroy();
    };
  }, [name, loops, reduce, replayKey]);

  return (
    <span
      ref={host}
      className="mh-motion"
      role="img"
      aria-label={label}
      data-motion={name}
      data-reduced={reduce ? "1" : "0"}
      style={{ width, height }}
    />
  );
}

// The activity pill: one running composition plus what is running. Only one
// of these is shown at a time per surface.
export function Activity({
  name,
  label,
  width = 108,
  height = 36,
}: {
  name: MotionName;
  label: string;
  width?: number;
  height?: number;
}) {
  return (
    <span className="mh-activity" role="status" aria-live="polite">
      <LottieMotion name={name} label={label} width={width} height={height} />
      <span className="mh-activity__label">{label}</span>
    </span>
  );
}
