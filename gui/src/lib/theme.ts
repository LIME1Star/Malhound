// Light is the default theme; dark is the alternate. The choice is kept
// in localStorage (UI preference only, no analysis data).
export type Theme = "light" | "dark";
const KEY = "malhound.theme";

export function getTheme(): Theme {
  try {
    const v = window.localStorage.getItem(KEY);
    if (v === "dark" || v === "light") return v;
  } catch {
    /* storage unavailable: fall through to the default */
  }
  return "light";
}

export function applyTheme(t: Theme): void {
  document.documentElement.dataset.theme = t;
  try {
    window.localStorage.setItem(KEY, t);
  } catch {
    /* ignore */
  }
}
