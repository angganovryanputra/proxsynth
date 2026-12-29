/** Tailwind build config — precompiled to a static stylesheet so the browser
 *  no longer runs the JIT compiler at load time (removes FOUC + runtime lag).
 *  Build: npx tailwindcss@3 -c tailwind.config.js -i frontend/src/tw-input.css \
 *         -o frontend/css/tailwind.build.css --minify
 *
 *  Colour families resolve to the --ds-* tokens in design-system.css, so every
 *  utility follows the active theme. Pick a family by meaning, not by hue:
 *  slate = neutral, sky = action, rose = risk, amber = needs checking,
 *  emerald = verified, purple = agent.
 */
const mix = (token, share) => `color-mix(in srgb, var(${token}) calc(<alpha-value> * ${share}%), transparent)`;

const tone = (name) => ({
  50: mix(`--ds-${name}`, 100), 100: mix(`--ds-${name}`, 100), 200: mix(`--ds-${name}`, 100),
  300: mix(`--ds-${name}`, 100), 400: mix(`--ds-${name}`, 100), 500: mix(`--ds-${name}`, 100),
  600: mix(`--ds-${name}-solid`, 100),
  700: mix(`--ds-${name}`, 55), 800: mix(`--ds-${name}`, 40),
  900: mix(`--ds-${name}`, 22), 950: mix(`--ds-${name}`, 13),
});

const neutral = {
  50: mix('--ds-ink', 100), 100: mix('--ds-ink', 100), 200: mix('--ds-ink', 100), 300: mix('--ds-ink', 100),
  400: mix('--ds-ink-dim', 100), 500: mix('--ds-ink-mute', 100), 600: mix('--ds-ink-mute', 100),
  700: mix('--ds-line-strong', 100), 800: mix('--ds-overlay', 100),
  900: mix('--ds-raised', 100), 950: mix('--ds-sunken', 100),
};

const signal = tone('signal');
const confirmed = tone('confirmed');
const potential = tone('potential');
const verified = tone('verified');
const agent = tone('agent');

module.exports = {
  darkMode: 'class',
  content: ['./frontend/**/*.html', './frontend/**/*.js'],
  theme: {
    extend: {
      colors: {
        slate: neutral, gray: neutral, zinc: neutral,
        sky: signal, cyan: signal, blue: signal, indigo: signal,
        rose: confirmed, red: confirmed, pink: confirmed,
        amber: potential, orange: potential, yellow: potential,
        emerald: verified, green: verified,
        purple: agent, violet: agent, teal: agent,
      },
      fontFamily: {
        sans: ['var(--ds-sans)'],
        mono: ['var(--ds-mono)'],
      },
    },
  },
  plugins: [],
};
