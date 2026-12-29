/**
 * Design tokens copied from the live web hubs (charity.html / vendor.html :root, line 18) so the app and the
 * site look like one product. tests/theme.test.ts fails if these drift from charity.html.
 * Fonts are the web's: Instrument Sans for headings, brand and body (charity.html / vendor.html), loaded in App.tsx.
 * Contrast (WCAG AA, UI spec 3.1): ink/bg 15.14, soft/panel 9.52, muted/panel 4.93, green button text 9.33.
 */
export const web = {
  bg: '#08182e', bg2: '#0a1d36', panel: '#0d2443', panel2: '#122c50',
  line: 'rgba(110,160,230,.10)', line2: 'rgba(110,160,230,.22)',
  ink: '#e9edf3', soft: '#c3cbd8', muted: '#8592a6', champ: '#2fd27f', champ2: '#19c37d',
  em: '#3ecf8e', cy: '#56c8e8', rose: '#e77b8a', amber: '#e8b45a',
} as const;

export const theme = {
  ...web,
  // primary button: web .btn.gold gradient #cdeedd -> #19c37d with #03180e text; RN has no CSS gradient, so the accent is used
  btn: '#2fd27f', btnInk: '#03180e', pillBorder: 'rgba(110,160,230,.60)',
  font: { body: 'InstrumentSans_400Regular', medium: 'InstrumentSans_500Medium', semibold: 'InstrumentSans_600SemiBold', heading: 'InstrumentSans_500Medium', mono: 'Menlo' },
  radius: { card: 14, field: 10, chip: 999, banner: 12 },
  space: { side: 16, gap: 12 },
  maxWidth: 480,
  minTarget: 44, // >= 44 x 44 pt on every control
  slide: { knob: 44, track: 52 }, // charity.html:201-209
} as const;

/** Homepage brand tokens (web/index.html :root), used before and during sign-in. */
export const entryTheme = {
  bg: '#0a2540', bg2: '#071c30', ink: '#eef1f6', white: '#ffffff',
  soft: '#dbe5f5', muted: '#9fb4d3', green: '#34e07f',
  accent: '#19c37d', accentDark: '#0fa35e', blue: '#4f8ef7',
  line: 'rgba(159,180,211,.18)', line2: 'rgba(159,180,211,.35)',
  surface: 'rgba(255,255,255,.04)',
  background: 'radial-gradient(110% 70% at 62% -10%,rgba(17,82,169,.38),transparent 62%),radial-gradient(70% 50% at 100% 100%,rgba(15,163,94,.10),transparent 60%)',
  button: 'linear-gradient(135deg,#0e8851,#0b884f)',
  bold: 'InstrumentSans_700Bold',
} as const;
