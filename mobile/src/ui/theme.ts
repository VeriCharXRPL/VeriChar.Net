/**
 * Design tokens copied from the live web hubs (charity.html / vendor.html :root, line 18) so the app and the
 * site look like one product. tests/theme.test.ts fails if these drift from charity.html.
 * Fonts are the web's: Newsreader (headings, brand) and Instrument Sans (body), loaded in App.tsx.
 * Contrast (WCAG AA, UI spec 3.1): ink/bg 16.96, soft/panel 11.39, muted/panel 5.90, gold button text 8.71.
 */
export const web = {
  bg: '#07090d', bg2: '#0b0e14', panel: '#0f131a', panel2: '#141a23',
  line: 'rgba(227,193,111,.10)', line2: 'rgba(227,193,111,.22)',
  ink: '#e9edf3', soft: '#c3cbd8', muted: '#8592a6', champ: '#e3c16f', champ2: '#d4af37',
  em: '#3ecf8e', cy: '#56c8e8', rose: '#e77b8a', amber: '#e8b45a',
} as const;

export const theme = {
  ...web,
  // primary button: web gradient #efe0b5 -> #d4af37 with #1a1407 text; RN has no CSS gradient, so the mid stop is used
  btn: '#e3c16f', btnInk: '#1a1407', pillBorder: 'rgba(212,175,55,.32)',
  font: { body: 'InstrumentSans_400Regular', medium: 'InstrumentSans_500Medium', semibold: 'InstrumentSans_600SemiBold', heading: 'Newsreader_500Medium', mono: 'Menlo' },
  radius: { card: 14, field: 10, chip: 999, banner: 12 },
  space: { side: 16, gap: 12 },
  maxWidth: 480,
  minTarget: 44, // >= 44 x 44 pt on every control
  slide: { knob: 44, track: 52 }, // charity.html:201-209
} as const;
