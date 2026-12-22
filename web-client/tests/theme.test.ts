import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';

const ROOT = join(import.meta.dirname, '..');
const css = readFileSync(join(ROOT, 'src/index.css'), 'utf8');

type Tokens = Record<string, string>;

/** The variables of the first block that opens with `opening`. */
function tokens(opening: string): Tokens {
  const start = css.indexOf(opening);
  assert.notEqual(start, -1, `${opening} is missing`);
  const block = css.slice(css.indexOf('{', start) + 1, css.indexOf('}', start));
  return Object.fromEntries([...block.matchAll(/--([\w-]+):\s*([^;]+);/g)].map((match) => [match[1]!, match[2]!.trim()]));
}

const light = tokens(':root {\n  color-scheme: light;');
const darkBySystem = tokens(':root:not([data-theme="light"]) {');
const darkByChoice = tokens(':root[data-theme="dark"] {\n  color-scheme');
const THEMES: readonly (readonly [string, Tokens])[] = [['light', light], ['dark', { ...light, ...darkByChoice }]];

type Rgb = readonly [number, number, number];

function rgb(theme: Tokens, name: string): Rgb {
  const hex = /^#([0-9A-F]{2})([0-9A-F]{2})([0-9A-F]{2})$/i.exec(theme[name] ?? '');
  assert.ok(hex, `--${name} is not a plain color`);
  return [parseInt(hex[1]!, 16), parseInt(hex[2]!, 16), parseInt(hex[3]!, 16)];
}

function mix(over: Rgb, under: Rgb, share: number): Rgb {
  return [0, 1, 2].map((index) => over[index]! * share + under[index]! * (1 - share)) as unknown as Rgb;
}

function contrast(one: Rgb, other: Rgb): number {
  const [bright, dim] = [one, other].map((color) => {
    const [red, green, blue] = color.map((part) => {
      const value = part / 255;
      return value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
    }) as [number, number, number];
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
  }).sort((a, b) => b - a) as [number, number];
  return (bright + 0.05) / (dim + 0.05);
}

test('dark by choice and dark by the system are the same theme', () => {
  assert.deepEqual(darkByChoice, darkBySystem);
  for (const name of Object.keys(darkByChoice)) assert.ok(name in light, `--${name} has no light value`);
});

test('text reaches WCAG AA on everything it stands on, in both themes', () => {
  const surfaces = ['background', 'background-secondary', 'surface', 'surface-secondary', 'surface-elevated'];
  const words = ['text-primary', 'text-secondary', 'text-tertiary', 'accent-text', 'success-text', 'warning-text', 'danger-text'];
  const pairs = [
    ...surfaces.flatMap((under) => words.map((over) => [over, under] as const)),
    ['title-bar-text', 'title-bar-background'], ['text-tertiary', 'title-bar-background-unfocused'],
    ['menu-bar-text', 'menu-bar-background'], ['text-on-danger', 'danger'], ['text-primary', 'dock-background'],
  ] as const;
  for (const [theme, values] of THEMES) {
    for (const [over, under] of pairs) {
      const ratio = contrast(rgb(values, over), rgb(values, under));
      assert.ok(ratio >= 4.5, `${theme}: --${over} on --${under} is ${ratio.toFixed(2)}`);
    }
  }
});

test('words on a tint of their own color reach it too', () => {
  const tints = [['accent-text', 'accent'], ['success-text', 'success'], ['warning-text', 'warning'], ['danger-text', 'danger']] as const;
  const shares = Object.fromEntries([...css.matchAll(/\.tint-(\w+) \{ background-color: color-mix\(in srgb, var\(--\w+\) (\d+)%/g)].map((match) => [match[1]!, Number(match[2]) / 100]));
  for (const [theme, values] of THEMES) {
    for (const [text, tint] of tints) {
      for (const under of ['background', 'background-secondary', 'surface']) {
        const share = shares[tint];
        assert.ok(share, `.tint-${tint} is missing`);
        const box = mix(rgb(values, tint), rgb(values, under), share);
        for (const word of [text, 'text-primary']) {
          const ratio = contrast(rgb(values, word), box);
          assert.ok(ratio >= 4.5, `${theme}: --${word} on a ${tint} tint over --${under} is ${ratio.toFixed(2)}`);
        }
      }
    }
  }
});

test('text on teal is as in the app: dark in the dark theme, white in the light one', () => {
  const dark = { ...light, ...darkByChoice };
  assert.ok(contrast(rgb(dark, 'text-on-accent'), rgb(dark, 'accent')) >= 4.5);
  // The app's look, and the one place that does not reach AA. Nothing else may join it.
  assert.equal(light['text-on-accent'], '#FFFFFF');
});

test('components name tokens, never a color', () => {
  // The avatar colors belong to the protocol: everyone in a pool sees the same ones.
  const files = readdirSync(join(ROOT, 'src'), { recursive: true, encoding: 'utf8' })
    .filter((file) => /\.tsx?$/.test(file) && !file.startsWith('protocol'));
  assert.ok(files.length > 40);
  for (const file of files) {
    const source = readFileSync(join(ROOT, 'src', file), 'utf8')
      // What a transparent picture stands on as a JPEG is part of the picture.
      .replace("ctx.fillStyle = '#fff'", '');
    assert.doesNotMatch(source, /['"`[(]#(?:[0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})\b/i, `${file} has a color of its own`);
    assert.doesNotMatch(source, /\b(?:rgba?|hsla?|oklch)\(\s*\d/i, `${file} has a color of its own`);
    assert.doesNotMatch(source, /\b(?:bg|text|border|ring|fill|stroke|from|to|via)-(?:black|white|(?:slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose)-\d+)\b/, `${file} uses a color that is no token`);
  }
});

test('nothing the page shows comes from anywhere else', () => {
  for (const file of ['src/index.css', 'index.html', 'public/favicon.svg']) {
    const source = readFileSync(join(ROOT, file), 'utf8').replaceAll('http://www.w3.org/2000/svg', '');
    assert.doesNotMatch(source, /(?:https?:)?\/\/[a-z0-9-]+\.[a-z]/i, `${file} names another host`);
    assert.doesNotMatch(source, /@font-face|@import\s+url/, `${file} loads a font`);
  }
  assert.deepEqual([...new Set([...css.matchAll(/url\(([^)]+)\)/g)].map((match) => match[1]))], ['"/wallpaper.webp"']);
});
