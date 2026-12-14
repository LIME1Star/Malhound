# MALHOUND Visual Asset Pack

Pre-1.0 desktop product assets. This pack follows the supplied identity brief: the hound is a grammar of evidence trails, not a mascot. No wolf, dog, paw, eye, flame, or animal silhouette is used in the interface assets. The existing MALHOUND brand mark is intentionally not redrawn.

## File map

- `icons/light/` — 25 SVG workspace and utility icons, dark ink for the light theme.
- `icons/dark/` — the same 25 SVGs, light ink for the dark theme.
- `badges/light/` and `badges/dark/` — six evidence states at 16, 20, and 24px (36 SVGs total; theme-specific proposed-state ink).
- `badges/badge.css` and `badges/badge-component.html` — labelled badge component pattern with a label slot.
- `motion/` — five Lottie compositions and CSS motion primitives.
- `motion/reduced/` — static one-frame Lottie counterparts for reduced-motion contexts.
- `motion/motion.css` and `motion/launch.css` — CSS animations, timing and reduced-motion behavior.
- `previews/` — visual overview sheets.

## Naming

SVGs use `mh-icon-<name>.svg` and `mh-badge-<state>-<size>.svg`. Lottie files use `mh-motion-<name>.json`; static counterparts append `-reduced`. Theme is represented by the `light/` or `dark/` directory, not by changing the file basename.

## Workspace icons

`investigation-home`, `binary-explorer`, `disassembly`, `control-flow`, `runtime-analysis`, `behavioural-analysis`, `evidence-explorer`, `report-viewer`.

## Utility icons

`play`, `stop`, `cancel`, `refresh`, `filter`, `search`, `jump-to`, `pin`, `compare`, `theme`, `settings`, `expand`, `collapse`, `warning`, `error`, `copy`, `export`.

All icon SVGs use a 24×24 viewBox, transparent background, 1.5px stroke, square caps and mitred joins. They are designed to retain a distinct silhouette at 16px. Light-theme ink is `#0d1014`; dark-theme ink is `#c3cbd3`.

## Evidence states

| State | Hue | Border | Glyph | Meaning |
|---|---|---|---|---|
| Observed | Blue `#6397c5` | Solid | Filled dot | Directly observed evidence |
| Inferred | Amber `#c28d43` | Dashed | Half-filled dot | Reasoned from evidence |
| Unknown | Faint `#62707d` | Dotted | Empty ring | Not established |
| Proposed | Paper / obsidian | Dashed | Outlined square | Candidate explanation or action |
| Confirmed | Green `#579a79` | Solid | Check | Independently confirmed |
| Rejected | Red `#b45f56` | Solid | Cross | Contradicted or ruled out |

Every state carries colour, border pattern and glyph simultaneously. Use the SVG file matching the current theme and required size. The HTML/CSS component is a reference implementation; replace its inline glyph and modifier class together when changing state. Keep labels visible in analysis surfaces rather than relying on colour alone.

## Motion and timing

| Asset | Duration | Intended behavior |
|---|---:|---|
| `mh-motion-analysing.json` | 1600ms loop | Angular scent path with a moving lead point; no spinner or progress-bar treatment |
| `mh-motion-trail-found.json` | 180ms once | Trail locks and endpoint resolves; no bounce |
| `mh-motion-trail-lost.json` | 400ms once | Active trace fades; a faint dotted continuation remains |
| `mh-motion-casting.json` | 1200ms loop | Irregular, staggered probes from one origin |
| `mh-motion-launch-sequence.json` | 2000ms once | Trail crossing composition; use `launch.css` for the 240ms field and 660ms wordmark reveal |
| Node focus | 120ms | Opacity only |
| Panel change | 140ms | Work area cross-fade only |
| Theme switch | 200ms | Colour interpolation only |

Default easing is `cubic-bezier(0.22, 0.61, 0.36, 1)`. The launch CSS allocates 240ms to field appearance, 660ms to wordmark reveal after the field, and 800ms to the scent line, within a 2000ms one-time sequence. Do not replay the launch animation on workspace changes.

### Reduced motion

Use the matching `motion/reduced/*-reduced.json` file instead of the animated Lottie when `prefers-reduced-motion: reduce` is active. The CSS also disables looping and transition motion, leaving stable end states; it never replaces motion with a pulse or shimmer.

## Theme and palette

| Token | Value |
|---|---|
| Ground / dark theme | `#0d1014` |
| Panels | `#151a20` |
| Raised surface | `#1c232b` |
| Border | `#303b46` |
| Paper / light theme ground | `#e4e8eb` |
| Text on dark | `#c3cbd3` |
| Strong text | `#e4e8eb` |
| Dim text | `#8f9ba6` |
| Faint text | `#62707d` |
| Single accent | `#c28d43` |

Supporting hues are reserved for semantic evidence: blue `#6397c5`, green `#579a79`, red `#b45f56`. Amber is not a surface fill or glow. Motion assets have transparent backgrounds; let the host application's light/dark theme own the field and surrounding surfaces.

## Integration notes

1. Load only one icon theme directory at a time. Keep SVGs at native dimensions or scale uniformly; do not add fills, shadows, gradients or rounded-pill containers.
2. Select evidence badges using the state, not the analyst's confidence in the UI wording. Preserve the label slot and the three redundant state channels.
3. Only one activity animation should be visible at a time. Prefer Lottie for the supplied compositions; use the CSS primitives where an existing SVG graph or trail should be animated in place.
4. Stop the analysing/casting loops when the work is no longer active. Run launch once per session, not on every panel mount.
5. Keep node focus, panel changes and theme switches within the exact timing table. The rail and status bar remain stationary during panel changes.
6. Use IBM Plex Sans for interface labels and IBM Plex Mono for addresses, byte counts and other monospaced values.

## Validation notes

This pack is authored from the supplied visual brief. The SVG and JSON files are syntactically generated and included in the preview sheets. Before shipping, test the Lottie compositions in the runtime used by the desktop application, and check all SVGs at 16px on the application's actual light and dark surfaces. The logo itself is not included in this pack because the brief prohibits introducing the animal mark into interface assets and does not request a brand-mark redraw.
