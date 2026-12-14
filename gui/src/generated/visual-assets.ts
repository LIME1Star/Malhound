// GENERATED FILE - do not edit. Regenerate with:
//   cd gui && python3 scripts/gen_visual_assets.py
//
// Source of truth: src/assets/visual-pack/ (icons, badges, motion).
// Every pack colour is folded to currentColor, so an icon or badge
// takes its ink from the theme tokens; light and dark files were
// verified to carry identical geometry.

export const ICON_NAMES = [
  "behavioural-analysis",
  "binary-explorer",
  "cancel",
  "collapse",
  "compare",
  "control-flow",
  "copy",
  "disassembly",
  "error",
  "evidence-explorer",
  "expand",
  "export",
  "filter",
  "investigation-home",
  "jump-to",
  "pin",
  "play",
  "refresh",
  "report-viewer",
  "runtime-analysis",
  "search",
  "settings",
  "stop",
  "theme",
  "warning"
] as const;
export type IconName = (typeof ICON_NAMES)[number];

// Inner SVG markup, 24x24 viewBox, stroke 1.5, square caps, mitred joins.
export const ICON_INNER: Record<IconName, string> = {
  "behavioural-analysis": "<path d=\"M4 5h16M4 12h16M4 19h16\"/><rect x=\"7\" y=\"3.5\" width=\"3\" height=\"3\"/><rect x=\"14\" y=\"10.5\" width=\"3\" height=\"3\"/><rect x=\"9\" y=\"17.5\" width=\"3\" height=\"3\"/>",
  "binary-explorer": "<path d=\"M5 4h9l5 4v12H5z\"/><path d=\"M14 4v4h5\"/><path d=\"M8 11h2M8 14h2M8 17h2M13 11h3M13 14h3M13 17h3\"/>",
  "cancel": "<circle cx=\"12\" cy=\"12\" r=\"8\"/><path d=\"m9 9 6 6m0-6-6 6\"/>",
  "collapse": "<path d=\"M9 4v5H4M15 4v5h5M4 15h5v5M20 15h-5v5\"/><path d=\"m4 9 5-5m6 0 5 5m0 6-5 5m-6 0-5-5\"/>",
  "compare": "<path d=\"M4 5h6v14H4zM14 5h6v14h-6z\"/><path d=\"M10 9h4M10 15h4\"/>",
  "control-flow": "<rect x=\"3.5\" y=\"3.5\" width=\"7\" height=\"5\"/><rect x=\"13.5\" y=\"15.5\" width=\"7\" height=\"5\"/><rect x=\"3.5\" y=\"15.5\" width=\"7\" height=\"5\"/><path d=\"M7 8.5v3.5h10v3.5M7 12h0\"/>",
  "copy": "<rect x=\"8\" y=\"7\" width=\"11\" height=\"13\"/><path d=\"M15 7V4H5v13h3\"/>",
  "disassembly": "<path d=\"M5 4v16\"/><path d=\"M8 6h3M8 10h8M8 14h5M8 18h9\"/><path d=\"M18 9l2 1-2 1M15 13l2 1-2 1\"/>",
  "error": "<circle cx=\"12\" cy=\"12\" r=\"8.5\"/><path d=\"m9 9 6 6m0-6-6 6\"/>",
  "evidence-explorer": "<circle cx=\"5\" cy=\"17\" r=\"2.5\"/><circle cx=\"19\" cy=\"7\" r=\"2.5\"/><path d=\"M7.5 17h3.2a3.3 3.3 0 0 0 3.3-3.3v-3.4A3.3 3.3 0 0 1 17.3 7H16.5\"/><path d=\"M11 12l2 1.7 2-1.7\"/>",
  "expand": "<path d=\"M4 9V4h5M15 4h5v5M20 15v5h-5M9 20H4v-5\"/><path d=\"M4 4l6 6M20 4l-6 6M20 20l-6-6M4 20l6-6\"/>",
  "export": "<path d=\"M5 12v7h14v-7\"/><path d=\"M12 15V3m-4 4 4-4 4 4\"/>",
  "filter": "<path d=\"M4 5h16l-6.2 7.1v5.4l-3.6 1.9v-7.3z\"/>",
  "investigation-home": "<path d=\"M4 8.5h6l2 2H20v9H4z\"/><path d=\"M4 8.5V6h6l2 2\"/><path d=\"M8 13h8M8 16h5\"/>",
  "jump-to": "<path d=\"M5 19V5h7\"/><path d=\"M10 9l4-4 5 5\"/><path d=\"M14 5h5v5\"/><path d=\"M11 13h8v6\"/>",
  "pin": "<path d=\"M12 21s7-7.2 7-12a7 7 0 1 0-14 0c0 4.8 7 12 7 12z\"/><circle cx=\"12\" cy=\"9\" r=\"2.2\"/>",
  "play": "<path d=\"M7 4.5v15l12-7.5z\"/>",
  "refresh": "<path d=\"M19 8V4l-3 3\"/><path d=\"M19 7a8 8 0 0 0-13.6 2M5 16v4l3-3\"/><path d=\"M5 17a8 8 0 0 0 13.6-2\"/>",
  "report-viewer": "<path d=\"M5 3.5h9l5 5v12H5z\"/><path d=\"M14 3.5v5h5M8 12h8M8 15.5h8M8 19h5\"/>",
  "runtime-analysis": "<circle cx=\"6\" cy=\"6\" r=\"2.5\"/><circle cx=\"18\" cy=\"18\" r=\"2.5\"/><path d=\"M8.5 6H14a4 4 0 0 1 4 4v5.5\"/><path d=\"M4 13h6M4 16h4M4 19h3\"/>",
  "search": "<circle cx=\"10.5\" cy=\"10.5\" r=\"6.5\"/><path d=\"m15.5 15.5 4.5 4.5\"/>",
  "settings": "<path d=\"M9.5 3.5h5l.8 2.2 2 .9 2.2-.8 2.5 4.3-1.5 1.8v2.2l1.5 1.8-2.5 4.3-2.2-.8-2 .9-.8 2.2h-5l-.8-2.2-2-.9-2.2.8L2 15.9l1.5-1.8v-2.2L2 10.1l2.5-4.3 2.2.8 2-.9z\"/><circle cx=\"12\" cy=\"13\" r=\"3\"/>",
  "stop": "<rect x=\"5\" y=\"5\" width=\"14\" height=\"14\"/>",
  "theme": "<path d=\"M12 3v2M12 19v2M3 12h2M19 12h2M5.6 5.6 7 7M17 17l1.4 1.4M18.4 5.6 17 7M7 17l-1.4 1.4\"/><path d=\"M12 7.5a4.5 4.5 0 1 0 4.5 4.5\"/>",
  "warning": "<path d=\"M12 3.5 21 20H3z\"/><path d=\"M12 9v5M12 17.2v.1\"/>",
};

export const EVIDENCE_STATES = [
  "observed",
  "inferred",
  "unknown",
  "proposed",
  "confirmed",
  "rejected"
] as const;
export type EvidenceState = (typeof EVIDENCE_STATES)[number];
export const BADGE_SIZES = [16, 20, 24] as const;
export type BadgeSize = (typeof BADGE_SIZES)[number];

// Inner SVG markup per state and pixel size. The box carries the
// state's border pattern, the inner mark carries its glyph.
export const BADGE_INNER: Record<EvidenceState, Record<BadgeSize, string>> = {
  observed: {
    16: "<rect x=\"1.6\" y=\"1.6\" width=\"12.8\" height=\"12.8\" rx=\"1.92\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.25\"/><circle cx=\"8.0\" cy=\"8.0\" r=\"2.32\" fill=\"currentColor\"/>",
    20: "<rect x=\"2\" y=\"2\" width=\"16\" height=\"16\" rx=\"2.4\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\"/><circle cx=\"10.0\" cy=\"10.0\" r=\"2.9\" fill=\"currentColor\"/>",
    24: "<rect x=\"2\" y=\"2\" width=\"20\" height=\"20\" rx=\"2.88\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\"/><circle cx=\"12.0\" cy=\"12.0\" r=\"3.4799999999999995\" fill=\"currentColor\"/>",
  },
  inferred: {
    16: "<rect x=\"1.6\" y=\"1.6\" width=\"12.8\" height=\"12.8\" rx=\"1.92\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.25\" stroke-dasharray=\"2.88 2.08\"/><circle cx=\"8.0\" cy=\"8.0\" r=\"2.4\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.25\"/><path d=\"M 8.0 5.6 A 2.4 2.4 0 0 0 8.0 10.4 Z\" fill=\"currentColor\"/>",
    20: "<rect x=\"2\" y=\"2\" width=\"16\" height=\"16\" rx=\"2.4\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-dasharray=\"3.5999999999999996 2.6\"/><circle cx=\"10.0\" cy=\"10.0\" r=\"3.0\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\"/><path d=\"M 10.0 7.0 A 3.0 3.0 0 0 0 10.0 13.0 Z\" fill=\"currentColor\"/>",
    24: "<rect x=\"2\" y=\"2\" width=\"20\" height=\"20\" rx=\"2.88\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-dasharray=\"4.32 3.12\"/><circle cx=\"12.0\" cy=\"12.0\" r=\"3.5999999999999996\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\"/><path d=\"M 12.0 8.4 A 3.5999999999999996 3.5999999999999996 0 0 0 12.0 15.6 Z\" fill=\"currentColor\"/>",
  },
  unknown: {
    16: "<rect x=\"1.6\" y=\"1.6\" width=\"12.8\" height=\"12.8\" rx=\"1.92\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.25\" stroke-dasharray=\"0.9 2.08\"/><circle cx=\"8.0\" cy=\"8.0\" r=\"2.72\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.25\"/>",
    20: "<rect x=\"2\" y=\"2\" width=\"16\" height=\"16\" rx=\"2.4\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-dasharray=\"1.1 2.6\"/><circle cx=\"10.0\" cy=\"10.0\" r=\"3.4000000000000004\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\"/>",
    24: "<rect x=\"2\" y=\"2\" width=\"20\" height=\"20\" rx=\"2.88\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-dasharray=\"1.32 3.12\"/><circle cx=\"12.0\" cy=\"12.0\" r=\"4.08\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\"/>",
  },
  proposed: {
    16: "<rect x=\"1.6\" y=\"1.6\" width=\"12.8\" height=\"12.8\" rx=\"1.92\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.25\" stroke-dasharray=\"2.88 2.08\"/><rect x=\"5.76\" y=\"5.76\" width=\"4.48\" height=\"4.48\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.25\"/>",
    20: "<rect x=\"2\" y=\"2\" width=\"16\" height=\"16\" rx=\"2.4\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-dasharray=\"3.5999999999999996 2.6\"/><rect x=\"7.199999999999999\" y=\"7.199999999999999\" width=\"5.6000000000000005\" height=\"5.6000000000000005\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\"/>",
    24: "<rect x=\"2\" y=\"2\" width=\"20\" height=\"20\" rx=\"2.88\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-dasharray=\"4.32 3.12\"/><rect x=\"8.64\" y=\"8.64\" width=\"6.720000000000001\" height=\"6.720000000000001\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\"/>",
  },
  confirmed: {
    16: "<rect x=\"1.6\" y=\"1.6\" width=\"12.8\" height=\"12.8\" rx=\"1.92\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.25\"/><path d=\"M 5.12 8.32 l 2.08 2.08 l 4.0 -4.64\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.25\" stroke-linecap=\"square\" stroke-linejoin=\"miter\"/>",
    20: "<rect x=\"2\" y=\"2\" width=\"16\" height=\"16\" rx=\"2.4\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\"/><path d=\"M 6.4 10.4 l 2.6 2.6 l 5.0 -5.8\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"square\" stroke-linejoin=\"miter\"/>",
    24: "<rect x=\"2\" y=\"2\" width=\"20\" height=\"20\" rx=\"2.88\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\"/><path d=\"M 7.68 12.48 l 3.12 3.12 l 6.0 -6.959999999999999\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"square\" stroke-linejoin=\"miter\"/>",
  },
  rejected: {
    16: "<rect x=\"1.6\" y=\"1.6\" width=\"12.8\" height=\"12.8\" rx=\"1.92\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.25\"/><path d=\"M 5.76 5.76 l 4.48 4.48 m 0 -4.48 l -4.48 4.48\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.25\" stroke-linecap=\"square\"/>",
    20: "<rect x=\"2\" y=\"2\" width=\"16\" height=\"16\" rx=\"2.4\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\"/><path d=\"M 7.199999999999999 7.199999999999999 l 5.6000000000000005 5.6000000000000005 m 0 -5.6000000000000005 l -5.6000000000000005 5.6000000000000005\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"square\"/>",
    24: "<rect x=\"2\" y=\"2\" width=\"20\" height=\"20\" rx=\"2.88\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\"/><path d=\"M 8.64 8.64 l 6.720000000000001 6.720000000000001 m 0 -6.720000000000001 l -6.720000000000001 6.720000000000001\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"square\"/>",
  },
};

// Lottie compositions, with the pack's one-frame reduced-motion
// counterpart for each.
export type MotionName = "analysing" | "casting" | "launch-sequence" | "trail-found" | "trail-lost";
export const MOTION: Record<MotionName, { full: unknown; reduced: unknown }> = {
  "analysing": {
    full: {
  "v": "5.7.4",
  "fr": 60,
  "ip": 0,
  "op": 96,
  "w": 240,
  "h": 80,
  "nm": "mh-motion-analysing",
  "ddd": 0,
  "assets": [],
  "layers": [
    {
      "ddd": 0,
      "ind": 1,
      "ty": 4,
      "nm": "Scent trail",
      "sr": 1,
      "ks": {
        "o": {
          "a": 0,
          "k": 100
        },
        "r": {
          "a": 0,
          "k": 0
        },
        "p": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "a": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "s": {
          "a": 0,
          "k": [
            100,
            100,
            100
          ]
        }
      },
      "ao": 0,
      "shapes": [
        {
          "ty": "gr",
          "it": [
            {
              "ty": "sh",
              "ks": {
                "a": 0,
                "k": {
                  "i": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "o": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "v": [
                    [
                      24.0,
                      56.0
                    ],
                    [
                      62.0,
                      35.0
                    ],
                    [
                      104.0,
                      43.0
                    ],
                    [
                      145.0,
                      19.0
                    ],
                    [
                      205.0,
                      29.0
                    ]
                  ],
                  "c": false
                }
              }
            },
            {
              "ty": "st",
              "c": {
                "a": 0,
                "k": [
                  0.7607843137254902,
                  0.5529411764705883,
                  0.2627450980392157,
                  1
                ]
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "w": {
                "a": 0,
                "k": 1.6
              },
              "lc": 3,
              "lj": 1,
              "ml": 4,
              "bm": 0
            },
            {
              "ty": "tr",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "a": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  100,
                  100
                ]
              },
              "r": {
                "a": 0,
                "k": 0
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "sk": {
                "a": 0,
                "k": 0
              },
              "sa": {
                "a": 0,
                "k": 0
              }
            }
          ]
        }
      ],
      "ip": 0,
      "op": 96,
      "st": 0,
      "bm": 0
    },
    {
      "ddd": 0,
      "ind": 2,
      "ty": 4,
      "nm": "Leading point",
      "sr": 1,
      "ks": {
        "o": {
          "a": 0,
          "k": 100
        },
        "r": {
          "a": 0,
          "k": 0
        },
        "p": {
          "a": 1,
          "k": [
            {
              "t": 0,
              "s": [
                24,
                56,
                0
              ],
              "e": [
                62,
                35,
                0
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 22,
              "s": [
                62,
                35,
                0
              ],
              "e": [
                104,
                43,
                0
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 46,
              "s": [
                104,
                43,
                0
              ],
              "e": [
                145,
                19,
                0
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 70,
              "s": [
                145,
                19,
                0
              ],
              "e": [
                205,
                29,
                0
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 95,
              "s": [
                205,
                29,
                0
              ]
            }
          ]
        },
        "a": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "s": {
          "a": 0,
          "k": [
            100,
            100,
            100
          ]
        }
      },
      "ao": 0,
      "shapes": [
        {
          "ty": "gr",
          "it": [
            {
              "ty": "el",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  5,
                  5
                ]
              },
              "d": 1
            },
            {
              "ty": "fl",
              "c": {
                "a": 0,
                "k": [
                  0.7607843137254902,
                  0.5529411764705883,
                  0.2627450980392157,
                  1
                ]
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "r": 1
            },
            {
              "ty": "tr",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "a": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  100,
                  100
                ]
              },
              "r": {
                "a": 0,
                "k": 0
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "sk": {
                "a": 0,
                "k": 0
              },
              "sa": {
                "a": 0,
                "k": 0
              }
            }
          ]
        }
      ],
      "ip": 0,
      "op": 96,
      "st": 0,
      "bm": 0
    }
  ],
  "markers": []
},
    reduced: {
  "v": "5.7.4",
  "fr": 60,
  "ip": 0,
  "op": 1,
  "w": 240,
  "h": 80,
  "nm": "mh-motion-analysing-reduced",
  "ddd": 0,
  "assets": [],
  "layers": [
    {
      "ddd": 0,
      "ind": 1,
      "ty": 4,
      "nm": "Static scent trail",
      "sr": 1,
      "ks": {
        "o": {
          "a": 0,
          "k": 100
        },
        "r": {
          "a": 0,
          "k": 0
        },
        "p": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "a": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "s": {
          "a": 0,
          "k": [
            100,
            100,
            100
          ]
        }
      },
      "ao": 0,
      "shapes": [
        {
          "ty": "gr",
          "it": [
            {
              "ty": "sh",
              "ks": {
                "a": 0,
                "k": {
                  "i": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "o": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "v": [
                    [
                      24.0,
                      56.0
                    ],
                    [
                      62.0,
                      35.0
                    ],
                    [
                      104.0,
                      43.0
                    ],
                    [
                      145.0,
                      19.0
                    ],
                    [
                      205.0,
                      29.0
                    ]
                  ],
                  "c": false
                }
              }
            },
            {
              "ty": "st",
              "c": {
                "a": 0,
                "k": [
                  0.7607843137254902,
                  0.5529411764705883,
                  0.2627450980392157,
                  1
                ]
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "w": {
                "a": 0,
                "k": 1.6
              },
              "lc": 3,
              "lj": 1,
              "ml": 4,
              "bm": 0
            },
            {
              "ty": "tr",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "a": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  100,
                  100
                ]
              },
              "r": {
                "a": 0,
                "k": 0
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "sk": {
                "a": 0,
                "k": 0
              },
              "sa": {
                "a": 0,
                "k": 0
              }
            }
          ]
        }
      ],
      "ip": 0,
      "op": 96,
      "st": 0,
      "bm": 0
    },
    {
      "ddd": 0,
      "ind": 2,
      "ty": 4,
      "nm": "Static lead point",
      "sr": 1,
      "ks": {
        "o": {
          "a": 0,
          "k": 100
        },
        "r": {
          "a": 0,
          "k": 0
        },
        "p": {
          "a": 1,
          "k": [
            {
              "t": 0,
              "s": [
                205,
                29,
                0
              ]
            }
          ]
        },
        "a": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "s": {
          "a": 0,
          "k": [
            100,
            100,
            100
          ]
        }
      },
      "ao": 0,
      "shapes": [
        {
          "ty": "gr",
          "it": [
            {
              "ty": "el",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  5,
                  5
                ]
              },
              "d": 1
            },
            {
              "ty": "fl",
              "c": {
                "a": 0,
                "k": [
                  0.7607843137254902,
                  0.5529411764705883,
                  0.2627450980392157,
                  1
                ]
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "r": 1
            },
            {
              "ty": "tr",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "a": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  100,
                  100
                ]
              },
              "r": {
                "a": 0,
                "k": 0
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "sk": {
                "a": 0,
                "k": 0
              },
              "sa": {
                "a": 0,
                "k": 0
              }
            }
          ]
        }
      ],
      "ip": 0,
      "op": 1,
      "st": 0,
      "bm": 0
    }
  ],
  "markers": []
},
  },
  "casting": {
    full: {
  "v": "5.7.4",
  "fr": 60,
  "ip": 0,
  "op": 72,
  "w": 240,
  "h": 80,
  "nm": "mh-motion-casting",
  "ddd": 0,
  "assets": [],
  "layers": [
    {
      "ddd": 0,
      "ind": 1,
      "ty": 4,
      "nm": "Search origin",
      "sr": 1,
      "ks": {
        "o": {
          "a": 0,
          "k": 100
        },
        "r": {
          "a": 0,
          "k": 0
        },
        "p": {
          "a": 1,
          "k": [
            {
              "t": 0,
              "s": [
                120,
                40,
                0
              ],
              "e": [
                120,
                40,
                0
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 71,
              "s": [
                120,
                40,
                0
              ]
            }
          ]
        },
        "a": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "s": {
          "a": 0,
          "k": [
            100,
            100,
            100
          ]
        }
      },
      "ao": 0,
      "shapes": [
        {
          "ty": "gr",
          "it": [
            {
              "ty": "el",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  4,
                  4
                ]
              },
              "d": 1
            },
            {
              "ty": "fl",
              "c": {
                "a": 0,
                "k": [
                  0.7607843137254902,
                  0.5529411764705883,
                  0.2627450980392157,
                  1
                ]
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "r": 1
            },
            {
              "ty": "tr",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "a": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  100,
                  100
                ]
              },
              "r": {
                "a": 0,
                "k": 0
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "sk": {
                "a": 0,
                "k": 0
              },
              "sa": {
                "a": 0,
                "k": 0
              }
            }
          ]
        }
      ],
      "ip": 0,
      "op": 96,
      "st": 0,
      "bm": 0
    },
    {
      "ddd": 0,
      "ind": 2,
      "ty": 4,
      "nm": "Probe 1",
      "sr": 1,
      "ks": {
        "o": {
          "a": 1,
          "k": [
            {
              "t": 0,
              "s": [
                0
              ],
              "e": [
                100
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 8,
              "s": [
                100
              ],
              "e": [
                0
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 24,
              "s": [
                0
              ],
              "e": [
                0
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 71,
              "s": [
                0
              ]
            }
          ]
        },
        "r": {
          "a": 0,
          "k": 0
        },
        "p": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "a": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "s": {
          "a": 0,
          "k": [
            100,
            100,
            100
          ]
        }
      },
      "ao": 0,
      "shapes": [
        {
          "ty": "gr",
          "it": [
            {
              "ty": "sh",
              "ks": {
                "a": 0,
                "k": {
                  "i": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "o": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "v": [
                    [
                      120.0,
                      40.0
                    ],
                    [
                      120.0,
                      16.0
                    ]
                  ],
                  "c": false
                }
              }
            },
            {
              "ty": "st",
              "c": {
                "a": 0,
                "k": [
                  0.7607843137254902,
                  0.5529411764705883,
                  0.2627450980392157,
                  1
                ]
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "w": {
                "a": 0,
                "k": 1.5
              },
              "lc": 3,
              "lj": 1,
              "ml": 4,
              "bm": 0
            },
            {
              "ty": "tr",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "a": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  100,
                  100
                ]
              },
              "r": {
                "a": 0,
                "k": 0
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "sk": {
                "a": 0,
                "k": 0
              },
              "sa": {
                "a": 0,
                "k": 0
              }
            }
          ]
        }
      ],
      "ip": 0,
      "op": 72,
      "st": 0,
      "bm": 0
    },
    {
      "ddd": 0,
      "ind": 3,
      "ty": 4,
      "nm": "Probe 2",
      "sr": 1,
      "ks": {
        "o": {
          "a": 1,
          "k": [
            {
              "t": 0,
              "s": [
                0
              ],
              "e": [
                100
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 13,
              "s": [
                100
              ],
              "e": [
                0
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 31,
              "s": [
                0
              ],
              "e": [
                0
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 71,
              "s": [
                0
              ]
            }
          ]
        },
        "r": {
          "a": 0,
          "k": 0
        },
        "p": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "a": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "s": {
          "a": 0,
          "k": [
            100,
            100,
            100
          ]
        }
      },
      "ao": 0,
      "shapes": [
        {
          "ty": "gr",
          "it": [
            {
              "ty": "sh",
              "ks": {
                "a": 0,
                "k": {
                  "i": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "o": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "v": [
                    [
                      120.0,
                      40.0
                    ],
                    [
                      150.0,
                      28.0
                    ]
                  ],
                  "c": false
                }
              }
            },
            {
              "ty": "st",
              "c": {
                "a": 0,
                "k": [
                  0.7607843137254902,
                  0.5529411764705883,
                  0.2627450980392157,
                  1
                ]
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "w": {
                "a": 0,
                "k": 1.5
              },
              "lc": 3,
              "lj": 1,
              "ml": 4,
              "bm": 0
            },
            {
              "ty": "tr",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "a": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  100,
                  100
                ]
              },
              "r": {
                "a": 0,
                "k": 0
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "sk": {
                "a": 0,
                "k": 0
              },
              "sa": {
                "a": 0,
                "k": 0
              }
            }
          ]
        }
      ],
      "ip": 0,
      "op": 72,
      "st": 0,
      "bm": 0
    },
    {
      "ddd": 0,
      "ind": 4,
      "ty": 4,
      "nm": "Probe 3",
      "sr": 1,
      "ks": {
        "o": {
          "a": 1,
          "k": [
            {
              "t": 0,
              "s": [
                0
              ],
              "e": [
                100
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 20,
              "s": [
                100
              ],
              "e": [
                0
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 36,
              "s": [
                0
              ],
              "e": [
                0
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 71,
              "s": [
                0
              ]
            }
          ]
        },
        "r": {
          "a": 0,
          "k": 0
        },
        "p": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "a": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "s": {
          "a": 0,
          "k": [
            100,
            100,
            100
          ]
        }
      },
      "ao": 0,
      "shapes": [
        {
          "ty": "gr",
          "it": [
            {
              "ty": "sh",
              "ks": {
                "a": 0,
                "k": {
                  "i": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "o": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "v": [
                    [
                      120.0,
                      40.0
                    ],
                    [
                      92.0,
                      57.0
                    ]
                  ],
                  "c": false
                }
              }
            },
            {
              "ty": "st",
              "c": {
                "a": 0,
                "k": [
                  0.7607843137254902,
                  0.5529411764705883,
                  0.2627450980392157,
                  1
                ]
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "w": {
                "a": 0,
                "k": 1.5
              },
              "lc": 3,
              "lj": 1,
              "ml": 4,
              "bm": 0
            },
            {
              "ty": "tr",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "a": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  100,
                  100
                ]
              },
              "r": {
                "a": 0,
                "k": 0
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "sk": {
                "a": 0,
                "k": 0
              },
              "sa": {
                "a": 0,
                "k": 0
              }
            }
          ]
        }
      ],
      "ip": 0,
      "op": 72,
      "st": 0,
      "bm": 0
    },
    {
      "ddd": 0,
      "ind": 5,
      "ty": 4,
      "nm": "Probe 4",
      "sr": 1,
      "ks": {
        "o": {
          "a": 1,
          "k": [
            {
              "t": 0,
              "s": [
                0
              ],
              "e": [
                100
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 28,
              "s": [
                100
              ],
              "e": [
                0
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 43,
              "s": [
                0
              ],
              "e": [
                0
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 71,
              "s": [
                0
              ]
            }
          ]
        },
        "r": {
          "a": 0,
          "k": 0
        },
        "p": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "a": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "s": {
          "a": 0,
          "k": [
            100,
            100,
            100
          ]
        }
      },
      "ao": 0,
      "shapes": [
        {
          "ty": "gr",
          "it": [
            {
              "ty": "sh",
              "ks": {
                "a": 0,
                "k": {
                  "i": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "o": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "v": [
                    [
                      120.0,
                      40.0
                    ],
                    [
                      137.0,
                      67.0
                    ]
                  ],
                  "c": false
                }
              }
            },
            {
              "ty": "st",
              "c": {
                "a": 0,
                "k": [
                  0.7607843137254902,
                  0.5529411764705883,
                  0.2627450980392157,
                  1
                ]
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "w": {
                "a": 0,
                "k": 1.5
              },
              "lc": 3,
              "lj": 1,
              "ml": 4,
              "bm": 0
            },
            {
              "ty": "tr",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "a": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  100,
                  100
                ]
              },
              "r": {
                "a": 0,
                "k": 0
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "sk": {
                "a": 0,
                "k": 0
              },
              "sa": {
                "a": 0,
                "k": 0
              }
            }
          ]
        }
      ],
      "ip": 0,
      "op": 72,
      "st": 0,
      "bm": 0
    }
  ],
  "markers": []
},
    reduced: {
  "v": "5.7.4",
  "fr": 60,
  "ip": 0,
  "op": 1,
  "w": 240,
  "h": 80,
  "nm": "mh-motion-casting-reduced",
  "ddd": 0,
  "assets": [],
  "layers": [
    {
      "ddd": 0,
      "ind": 1,
      "ty": 4,
      "nm": "Search origin",
      "sr": 1,
      "ks": {
        "o": {
          "a": 0,
          "k": 100
        },
        "r": {
          "a": 0,
          "k": 0
        },
        "p": {
          "a": 1,
          "k": [
            {
              "t": 0,
              "s": [
                120,
                40,
                0
              ]
            }
          ]
        },
        "a": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "s": {
          "a": 0,
          "k": [
            100,
            100,
            100
          ]
        }
      },
      "ao": 0,
      "shapes": [
        {
          "ty": "gr",
          "it": [
            {
              "ty": "el",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  4,
                  4
                ]
              },
              "d": 1
            },
            {
              "ty": "fl",
              "c": {
                "a": 0,
                "k": [
                  0.7607843137254902,
                  0.5529411764705883,
                  0.2627450980392157,
                  1
                ]
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "r": 1
            },
            {
              "ty": "tr",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "a": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  100,
                  100
                ]
              },
              "r": {
                "a": 0,
                "k": 0
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "sk": {
                "a": 0,
                "k": 0
              },
              "sa": {
                "a": 0,
                "k": 0
              }
            }
          ]
        }
      ],
      "ip": 0,
      "op": 1,
      "st": 0,
      "bm": 0
    }
  ],
  "markers": []
},
  },
  "launch-sequence": {
    full: {
  "v": "5.7.4",
  "fr": 60,
  "ip": 0,
  "op": 120,
  "w": 240,
  "h": 80,
  "nm": "mh-motion-launch-sequence",
  "ddd": 0,
  "assets": [],
  "layers": [
    {
      "ddd": 0,
      "ind": 1,
      "ty": 4,
      "nm": "Launch scent trail",
      "sr": 1,
      "ks": {
        "o": {
          "a": 1,
          "k": [
            {
              "t": 0,
              "s": [
                0
              ],
              "e": [
                100
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 14,
              "s": [
                100
              ],
              "e": [
                100
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 62,
              "s": [
                100
              ],
              "e": [
                0
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 110,
              "s": [
                0
              ],
              "e": [
                0
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 119,
              "s": [
                0
              ]
            }
          ]
        },
        "r": {
          "a": 0,
          "k": 0
        },
        "p": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "a": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "s": {
          "a": 0,
          "k": [
            100,
            100,
            100
          ]
        }
      },
      "ao": 0,
      "shapes": [
        {
          "ty": "gr",
          "it": [
            {
              "ty": "sh",
              "ks": {
                "a": 0,
                "k": {
                  "i": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "o": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "v": [
                    [
                      14.0,
                      50.0
                    ],
                    [
                      88.0,
                      50.0
                    ],
                    [
                      120.0,
                      34.0
                    ],
                    [
                      152.0,
                      50.0
                    ],
                    [
                      226.0,
                      50.0
                    ]
                  ],
                  "c": false
                }
              }
            },
            {
              "ty": "st",
              "c": {
                "a": 0,
                "k": [
                  0.7607843137254902,
                  0.5529411764705883,
                  0.2627450980392157,
                  1
                ]
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "w": {
                "a": 0,
                "k": 1.5
              },
              "lc": 3,
              "lj": 1,
              "ml": 4,
              "bm": 0
            },
            {
              "ty": "tr",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "a": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  100,
                  100
                ]
              },
              "r": {
                "a": 0,
                "k": 0
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "sk": {
                "a": 0,
                "k": 0
              },
              "sa": {
                "a": 0,
                "k": 0
              }
            }
          ]
        }
      ],
      "ip": 0,
      "op": 96,
      "st": 0,
      "bm": 0
    },
    {
      "ddd": 0,
      "ind": 2,
      "ty": 4,
      "nm": "Launch point",
      "sr": 1,
      "ks": {
        "o": {
          "a": 1,
          "k": [
            {
              "t": 0,
              "s": [
                0
              ],
              "e": [
                100
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 14,
              "s": [
                100
              ],
              "e": [
                100
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 119,
              "s": [
                100
              ]
            }
          ]
        },
        "r": {
          "a": 0,
          "k": 0
        },
        "p": {
          "a": 1,
          "k": [
            {
              "t": 0,
              "s": [
                14,
                50,
                0
              ],
              "e": [
                120,
                34,
                0
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 48,
              "s": [
                120,
                34,
                0
              ],
              "e": [
                226,
                50,
                0
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 119,
              "s": [
                226,
                50,
                0
              ]
            }
          ]
        },
        "a": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "s": {
          "a": 0,
          "k": [
            100,
            100,
            100
          ]
        }
      },
      "ao": 0,
      "shapes": [
        {
          "ty": "gr",
          "it": [
            {
              "ty": "el",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  5,
                  5
                ]
              },
              "d": 1
            },
            {
              "ty": "fl",
              "c": {
                "a": 0,
                "k": [
                  0.7607843137254902,
                  0.5529411764705883,
                  0.2627450980392157,
                  1
                ]
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "r": 1
            },
            {
              "ty": "tr",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "a": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  100,
                  100
                ]
              },
              "r": {
                "a": 0,
                "k": 0
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "sk": {
                "a": 0,
                "k": 0
              },
              "sa": {
                "a": 0,
                "k": 0
              }
            }
          ]
        }
      ],
      "ip": 0,
      "op": 96,
      "st": 0,
      "bm": 0
    }
  ],
  "markers": []
},
    reduced: {
  "v": "5.7.4",
  "fr": 60,
  "ip": 0,
  "op": 1,
  "w": 240,
  "h": 80,
  "nm": "mh-motion-launch-sequence-reduced",
  "ddd": 0,
  "assets": [],
  "layers": [
    {
      "ddd": 0,
      "ind": 1,
      "ty": 4,
      "nm": "Settled launch trail",
      "sr": 1,
      "ks": {
        "o": {
          "a": 0,
          "k": 100
        },
        "r": {
          "a": 0,
          "k": 0
        },
        "p": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "a": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "s": {
          "a": 0,
          "k": [
            100,
            100,
            100
          ]
        }
      },
      "ao": 0,
      "shapes": [
        {
          "ty": "gr",
          "it": [
            {
              "ty": "sh",
              "ks": {
                "a": 0,
                "k": {
                  "i": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "o": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "v": [
                    [
                      14.0,
                      50.0
                    ],
                    [
                      88.0,
                      50.0
                    ],
                    [
                      120.0,
                      34.0
                    ],
                    [
                      152.0,
                      50.0
                    ],
                    [
                      226.0,
                      50.0
                    ]
                  ],
                  "c": false
                }
              }
            },
            {
              "ty": "st",
              "c": {
                "a": 0,
                "k": [
                  0.7607843137254902,
                  0.5529411764705883,
                  0.2627450980392157,
                  1
                ]
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "w": {
                "a": 0,
                "k": 1.5
              },
              "lc": 3,
              "lj": 1,
              "ml": 4,
              "bm": 0
            },
            {
              "ty": "tr",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "a": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  100,
                  100
                ]
              },
              "r": {
                "a": 0,
                "k": 0
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "sk": {
                "a": 0,
                "k": 0
              },
              "sa": {
                "a": 0,
                "k": 0
              }
            }
          ]
        }
      ],
      "ip": 0,
      "op": 1,
      "st": 0,
      "bm": 0
    },
    {
      "ddd": 0,
      "ind": 2,
      "ty": 4,
      "nm": "Settled endpoint",
      "sr": 1,
      "ks": {
        "o": {
          "a": 0,
          "k": 100
        },
        "r": {
          "a": 0,
          "k": 0
        },
        "p": {
          "a": 1,
          "k": [
            {
              "t": 0,
              "s": [
                226,
                50,
                0
              ]
            }
          ]
        },
        "a": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "s": {
          "a": 0,
          "k": [
            100,
            100,
            100
          ]
        }
      },
      "ao": 0,
      "shapes": [
        {
          "ty": "gr",
          "it": [
            {
              "ty": "el",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  5,
                  5
                ]
              },
              "d": 1
            },
            {
              "ty": "fl",
              "c": {
                "a": 0,
                "k": [
                  0.7607843137254902,
                  0.5529411764705883,
                  0.2627450980392157,
                  1
                ]
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "r": 1
            },
            {
              "ty": "tr",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "a": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  100,
                  100
                ]
              },
              "r": {
                "a": 0,
                "k": 0
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "sk": {
                "a": 0,
                "k": 0
              },
              "sa": {
                "a": 0,
                "k": 0
              }
            }
          ]
        }
      ],
      "ip": 0,
      "op": 1,
      "st": 0,
      "bm": 0
    }
  ],
  "markers": []
},
  },
  "trail-found": {
    full: {
  "v": "5.7.4",
  "fr": 60,
  "ip": 0,
  "op": 11,
  "w": 240,
  "h": 80,
  "nm": "mh-motion-trail-found",
  "ddd": 0,
  "assets": [],
  "layers": [
    {
      "ddd": 0,
      "ind": 1,
      "ty": 4,
      "nm": "Resolved trail",
      "sr": 1,
      "ks": {
        "o": {
          "a": 0,
          "k": 100
        },
        "r": {
          "a": 0,
          "k": 0
        },
        "p": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "a": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "s": {
          "a": 0,
          "k": [
            100,
            100,
            100
          ]
        }
      },
      "ao": 0,
      "shapes": [
        {
          "ty": "gr",
          "it": [
            {
              "ty": "sh",
              "ks": {
                "a": 0,
                "k": {
                  "i": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "o": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "v": [
                    [
                      24.0,
                      56.0
                    ],
                    [
                      62.0,
                      35.0
                    ],
                    [
                      104.0,
                      43.0
                    ],
                    [
                      145.0,
                      19.0
                    ],
                    [
                      205.0,
                      29.0
                    ]
                  ],
                  "c": false
                }
              }
            },
            {
              "ty": "st",
              "c": {
                "a": 0,
                "k": [
                  0.7607843137254902,
                  0.5529411764705883,
                  0.2627450980392157,
                  1
                ]
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "w": {
                "a": 0,
                "k": 1.6
              },
              "lc": 3,
              "lj": 1,
              "ml": 4,
              "bm": 0
            },
            {
              "ty": "tr",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "a": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  100,
                  100
                ]
              },
              "r": {
                "a": 0,
                "k": 0
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "sk": {
                "a": 0,
                "k": 0
              },
              "sa": {
                "a": 0,
                "k": 0
              }
            }
          ]
        }
      ],
      "ip": 0,
      "op": 96,
      "st": 0,
      "bm": 0
    },
    {
      "ddd": 0,
      "ind": 2,
      "ty": 4,
      "nm": "Resolved node",
      "sr": 1,
      "ks": {
        "o": {
          "a": 0,
          "k": 100
        },
        "r": {
          "a": 0,
          "k": 0
        },
        "p": {
          "a": 1,
          "k": [
            {
              "t": 0,
              "s": [
                205,
                29,
                0
              ],
              "e": [
                205,
                29,
                0
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 10,
              "s": [
                205,
                29,
                0
              ]
            }
          ]
        },
        "a": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "s": {
          "a": 0,
          "k": [
            100,
            100,
            100
          ]
        }
      },
      "ao": 0,
      "shapes": [
        {
          "ty": "gr",
          "it": [
            {
              "ty": "el",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  6,
                  6
                ]
              },
              "d": 1
            },
            {
              "ty": "fl",
              "c": {
                "a": 0,
                "k": [
                  0.7607843137254902,
                  0.5529411764705883,
                  0.2627450980392157,
                  1
                ]
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "r": 1
            },
            {
              "ty": "tr",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "a": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  100,
                  100
                ]
              },
              "r": {
                "a": 0,
                "k": 0
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "sk": {
                "a": 0,
                "k": 0
              },
              "sa": {
                "a": 0,
                "k": 0
              }
            }
          ]
        }
      ],
      "ip": 0,
      "op": 96,
      "st": 0,
      "bm": 0
    }
  ],
  "markers": []
},
    reduced: {
  "v": "5.7.4",
  "fr": 60,
  "ip": 0,
  "op": 1,
  "w": 240,
  "h": 80,
  "nm": "mh-motion-trail-found-reduced",
  "ddd": 0,
  "assets": [],
  "layers": [
    {
      "ddd": 0,
      "ind": 1,
      "ty": 4,
      "nm": "Resolved trail",
      "sr": 1,
      "ks": {
        "o": {
          "a": 0,
          "k": 100
        },
        "r": {
          "a": 0,
          "k": 0
        },
        "p": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "a": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "s": {
          "a": 0,
          "k": [
            100,
            100,
            100
          ]
        }
      },
      "ao": 0,
      "shapes": [
        {
          "ty": "gr",
          "it": [
            {
              "ty": "sh",
              "ks": {
                "a": 0,
                "k": {
                  "i": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "o": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "v": [
                    [
                      24.0,
                      56.0
                    ],
                    [
                      62.0,
                      35.0
                    ],
                    [
                      104.0,
                      43.0
                    ],
                    [
                      145.0,
                      19.0
                    ],
                    [
                      205.0,
                      29.0
                    ]
                  ],
                  "c": false
                }
              }
            },
            {
              "ty": "st",
              "c": {
                "a": 0,
                "k": [
                  0.7607843137254902,
                  0.5529411764705883,
                  0.2627450980392157,
                  1
                ]
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "w": {
                "a": 0,
                "k": 1.6
              },
              "lc": 3,
              "lj": 1,
              "ml": 4,
              "bm": 0
            },
            {
              "ty": "tr",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "a": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  100,
                  100
                ]
              },
              "r": {
                "a": 0,
                "k": 0
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "sk": {
                "a": 0,
                "k": 0
              },
              "sa": {
                "a": 0,
                "k": 0
              }
            }
          ]
        }
      ],
      "ip": 0,
      "op": 1,
      "st": 0,
      "bm": 0
    },
    {
      "ddd": 0,
      "ind": 2,
      "ty": 4,
      "nm": "Resolved node",
      "sr": 1,
      "ks": {
        "o": {
          "a": 0,
          "k": 100
        },
        "r": {
          "a": 0,
          "k": 0
        },
        "p": {
          "a": 1,
          "k": [
            {
              "t": 0,
              "s": [
                205,
                29,
                0
              ]
            }
          ]
        },
        "a": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "s": {
          "a": 0,
          "k": [
            100,
            100,
            100
          ]
        }
      },
      "ao": 0,
      "shapes": [
        {
          "ty": "gr",
          "it": [
            {
              "ty": "el",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  6,
                  6
                ]
              },
              "d": 1
            },
            {
              "ty": "fl",
              "c": {
                "a": 0,
                "k": [
                  0.7607843137254902,
                  0.5529411764705883,
                  0.2627450980392157,
                  1
                ]
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "r": 1
            },
            {
              "ty": "tr",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "a": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  100,
                  100
                ]
              },
              "r": {
                "a": 0,
                "k": 0
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "sk": {
                "a": 0,
                "k": 0
              },
              "sa": {
                "a": 0,
                "k": 0
              }
            }
          ]
        }
      ],
      "ip": 0,
      "op": 1,
      "st": 0,
      "bm": 0
    }
  ],
  "markers": []
},
  },
  "trail-lost": {
    full: {
  "v": "5.7.4",
  "fr": 60,
  "ip": 0,
  "op": 24,
  "w": 240,
  "h": 80,
  "nm": "mh-motion-trail-lost",
  "ddd": 0,
  "assets": [],
  "layers": [
    {
      "ddd": 0,
      "ind": 1,
      "ty": 4,
      "nm": "Fading trace",
      "sr": 1,
      "ks": {
        "o": {
          "a": 1,
          "k": [
            {
              "t": 0,
              "s": [
                100
              ],
              "e": [
                0
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 24,
              "s": [
                0
              ]
            }
          ]
        },
        "r": {
          "a": 0,
          "k": 0
        },
        "p": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "a": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "s": {
          "a": 0,
          "k": [
            100,
            100,
            100
          ]
        }
      },
      "ao": 0,
      "shapes": [
        {
          "ty": "gr",
          "it": [
            {
              "ty": "sh",
              "ks": {
                "a": 0,
                "k": {
                  "i": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "o": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "v": [
                    [
                      24.0,
                      56.0
                    ],
                    [
                      62.0,
                      35.0
                    ],
                    [
                      104.0,
                      43.0
                    ],
                    [
                      145.0,
                      19.0
                    ],
                    [
                      205.0,
                      29.0
                    ]
                  ],
                  "c": false
                }
              }
            },
            {
              "ty": "st",
              "c": {
                "a": 0,
                "k": [
                  0.7607843137254902,
                  0.5529411764705883,
                  0.2627450980392157,
                  1
                ]
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "w": {
                "a": 0,
                "k": 1.5
              },
              "lc": 3,
              "lj": 1,
              "ml": 4,
              "bm": 0
            },
            {
              "ty": "tr",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "a": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  100,
                  100
                ]
              },
              "r": {
                "a": 0,
                "k": 0
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "sk": {
                "a": 0,
                "k": 0
              },
              "sa": {
                "a": 0,
                "k": 0
              }
            }
          ]
        }
      ],
      "ip": 0,
      "op": 96,
      "st": 0,
      "bm": 0
    },
    {
      "ddd": 0,
      "ind": 2,
      "ty": 4,
      "nm": "Cold continuation",
      "sr": 1,
      "ks": {
        "o": {
          "a": 1,
          "k": [
            {
              "t": 0,
              "s": [
                0
              ],
              "e": [
                100
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 24,
              "s": [
                100
              ]
            }
          ]
        },
        "r": {
          "a": 0,
          "k": 0
        },
        "p": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "a": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "s": {
          "a": 0,
          "k": [
            100,
            100,
            100
          ]
        }
      },
      "ao": 0,
      "shapes": [
        {
          "ty": "gr",
          "it": [
            {
              "ty": "sh",
              "ks": {
                "a": 0,
                "k": {
                  "i": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "o": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "v": [
                    [
                      145.0,
                      19.0
                    ],
                    [
                      160.0,
                      21.0
                    ],
                    [
                      176.0,
                      24.0
                    ],
                    [
                      193.0,
                      27.0
                    ],
                    [
                      205.0,
                      29.0
                    ]
                  ],
                  "c": false
                }
              }
            },
            {
              "ty": "st",
              "c": {
                "a": 0,
                "k": [
                  0.5607843137254902,
                  0.6078431372549019,
                  0.6509803921568628,
                  1
                ]
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "w": {
                "a": 0,
                "k": 1.35
              },
              "lc": 3,
              "lj": 1,
              "ml": 4,
              "bm": 0,
              "d": [
                {
                  "n": "d",
                  "v": {
                    "a": 0,
                    "k": 1.2
                  }
                },
                {
                  "n": "g",
                  "v": {
                    "a": 0,
                    "k": 3.8
                  }
                },
                {
                  "n": "o",
                  "v": {
                    "a": 0,
                    "k": 0
                  }
                }
              ]
            },
            {
              "ty": "tr",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "a": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  100,
                  100
                ]
              },
              "r": {
                "a": 0,
                "k": 0
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "sk": {
                "a": 0,
                "k": 0
              },
              "sa": {
                "a": 0,
                "k": 0
              }
            }
          ]
        }
      ],
      "ip": 0,
      "op": 96,
      "st": 0,
      "bm": 0
    },
    {
      "ddd": 0,
      "ind": 3,
      "ty": 4,
      "nm": "Last known point",
      "sr": 1,
      "ks": {
        "o": {
          "a": 1,
          "k": [
            {
              "t": 0,
              "s": [
                100
              ],
              "e": [
                0
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 24,
              "s": [
                0
              ]
            }
          ]
        },
        "r": {
          "a": 0,
          "k": 0
        },
        "p": {
          "a": 1,
          "k": [
            {
              "t": 0,
              "s": [
                205,
                29,
                0
              ],
              "e": [
                205,
                29,
                0
              ],
              "o": {
                "x": [
                  0.22
                ],
                "y": [
                  0.61
                ]
              },
              "i": {
                "x": [
                  0.36
                ],
                "y": [
                  1
                ]
              }
            },
            {
              "t": 23,
              "s": [
                205,
                29,
                0
              ]
            }
          ]
        },
        "a": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "s": {
          "a": 0,
          "k": [
            100,
            100,
            100
          ]
        }
      },
      "ao": 0,
      "shapes": [
        {
          "ty": "gr",
          "it": [
            {
              "ty": "el",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  4,
                  4
                ]
              },
              "d": 1
            },
            {
              "ty": "fl",
              "c": {
                "a": 0,
                "k": [
                  0.5607843137254902,
                  0.6078431372549019,
                  0.6509803921568628,
                  1
                ]
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "r": 1
            },
            {
              "ty": "tr",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "a": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  100,
                  100
                ]
              },
              "r": {
                "a": 0,
                "k": 0
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "sk": {
                "a": 0,
                "k": 0
              },
              "sa": {
                "a": 0,
                "k": 0
              }
            }
          ]
        }
      ],
      "ip": 0,
      "op": 96,
      "st": 0,
      "bm": 0
    }
  ],
  "markers": []
},
    reduced: {
  "v": "5.7.4",
  "fr": 60,
  "ip": 0,
  "op": 1,
  "w": 240,
  "h": 80,
  "nm": "mh-motion-trail-lost-reduced",
  "ddd": 0,
  "assets": [],
  "layers": [
    {
      "ddd": 0,
      "ind": 1,
      "ty": 4,
      "nm": "Cold continuation",
      "sr": 1,
      "ks": {
        "o": {
          "a": 0,
          "k": 100
        },
        "r": {
          "a": 0,
          "k": 0
        },
        "p": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "a": {
          "a": 0,
          "k": [
            0,
            0,
            0
          ]
        },
        "s": {
          "a": 0,
          "k": [
            100,
            100,
            100
          ]
        }
      },
      "ao": 0,
      "shapes": [
        {
          "ty": "gr",
          "it": [
            {
              "ty": "sh",
              "ks": {
                "a": 0,
                "k": {
                  "i": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "o": [
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ],
                    [
                      0,
                      0
                    ]
                  ],
                  "v": [
                    [
                      145.0,
                      19.0
                    ],
                    [
                      160.0,
                      21.0
                    ],
                    [
                      176.0,
                      24.0
                    ],
                    [
                      193.0,
                      27.0
                    ],
                    [
                      205.0,
                      29.0
                    ]
                  ],
                  "c": false
                }
              }
            },
            {
              "ty": "st",
              "c": {
                "a": 0,
                "k": [
                  0.5607843137254902,
                  0.6078431372549019,
                  0.6509803921568628,
                  1
                ]
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "w": {
                "a": 0,
                "k": 1.35
              },
              "lc": 3,
              "lj": 1,
              "ml": 4,
              "bm": 0,
              "d": [
                {
                  "n": "d",
                  "v": {
                    "a": 0,
                    "k": 1.2
                  }
                },
                {
                  "n": "g",
                  "v": {
                    "a": 0,
                    "k": 3.8
                  }
                },
                {
                  "n": "o",
                  "v": {
                    "a": 0,
                    "k": 0
                  }
                }
              ]
            },
            {
              "ty": "tr",
              "p": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "a": {
                "a": 0,
                "k": [
                  0,
                  0
                ]
              },
              "s": {
                "a": 0,
                "k": [
                  100,
                  100
                ]
              },
              "r": {
                "a": 0,
                "k": 0
              },
              "o": {
                "a": 0,
                "k": 100
              },
              "sk": {
                "a": 0,
                "k": 0
              },
              "sa": {
                "a": 0,
                "k": 0
              }
            }
          ]
        }
      ],
      "ip": 0,
      "op": 1,
      "st": 0,
      "bm": 0
    }
  ],
  "markers": []
},
  },
};
