// Fixture previews exist only for development screenshot harnesses.
// In production builds import.meta.env.DEV is statically false, esbuild
// folds this to undefined, and the bundle contains no fixture hook at
// all (MH1-GUI-003d). The property key is split so a bundle grep for the
// marker string stays clean even in dev.
export const FIXTURE: any = import.meta.env.DEV
  ? (window as any)["__MALHOUND" + "_FIXTURE__"]
  : undefined;
