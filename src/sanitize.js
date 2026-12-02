// DNS answers and fetched policy files are attacker-controlled input. Before
// any of it can reach a terminal or a rendered report, control characters and
// bidirectional override characters are replaced with a visible escape so a
// hostile record cannot hide text, forge report lines or drive the terminal.

const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;
const UNSAFE_KEEP_NEWLINES = /[\u0000-\u0009\u000b\u000c\u000e-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;

function escapeChar(char) {
  const code = char.charCodeAt(0);
  return code <= 0xff ? `\\x${code.toString(16).padStart(2, '0')}` : `\\u${code.toString(16).padStart(4, '0')}`;
}

/** Replace control and bidi override characters with a visible escape. */
export function visibleControls(text) {
  return String(text).replace(UNSAFE, escapeChar);
}

/** Same, but line feeds and carriage returns are kept (for multi-line documents). */
export function visibleControlsKeepNewlines(text) {
  return String(text).replace(UNSAFE_KEEP_NEWLINES, escapeChar);
}
