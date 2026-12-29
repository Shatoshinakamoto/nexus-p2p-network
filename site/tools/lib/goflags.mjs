/**
 * File: site/tools/lib/goflags.mjs
 * Purpose: Reads the command line options of the repository's Go programs from their source (the calls of the standard
 *          `flag` package), so a page can show them as a table and a check can refuse an option that does not exist.
 * Inputs:  the `.go` files of one program folder below a `cmd/` folder. Read only; nothing is run.
 * Outputs: a list of options with name, kind, default, help text, sub-command, file and line.
 * Trust boundary: the source files are this repository's own; the text that comes out is escaped by the caller.
 * Security controls:
 *   - CWE-22: a program is looked up by its name in a fixed set of folders, never by a path from a page.
 *   - CWE-1333: a hand-written scanner walks the text once; no pattern has nested repeats.
 *   - CWE-400: files over 1 MiB are skipped, a call is read for at most 4,000 characters.
 * Dependencies: Node.js built-in modules only.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

/** Folders that hold one sub-folder per Go program. */
export const CMD_DIRS = ['P2P-AI-Gateways/Go/cmd', 'P2P-AI-Nodes/Go/cmd'];
const MAX_FILE = 1024 * 1024;
const MAX_CALL = 4000;
/** `x.String("name", …)`: the value is returned. `x.StringVar(&v, "name", …)`: the value is stored. */
const CALL_RE = /\b([A-Za-z_][A-Za-z0-9_]*)\.(String|Bool|Int64|Int|Uint64|Uint|Duration|Float64|Func|BoolFunc|Var)(Var)?\(/g;
const KIND = { String: 'text', Bool: 'yes or no', Int: 'number', Int64: 'number', Uint: 'number', Uint64: 'number', Float64: 'number', Duration: 'time, such as 30s', Func: 'text', BoolFunc: 'yes or no', Var: 'text' };

/**
 * Splits the arguments of a call that starts after its opening bracket.
 * @param {string} text source text
 * @param {number} at index of the first character after `(`
 * @returns {string[]} the arguments as they stand in the source; empty when the call does not close in time
 */
function callArguments(text, at) {
  const out = []; let depth = 0; let start = at; let quote = '';
  for (let i = at; i < Math.min(text.length, at + MAX_CALL); i += 1) {
    const c = text[i];
    if (quote) {
      if (c === '\\' && quote === '"') { i += 1; continue; }
      if (c === quote) quote = '';
      continue;
    }
    if (c === '"' || c === '`' || c === "'") { quote = c; continue; }
    if (c === '(' || c === '{' || c === '[') depth += 1;
    else if (c === ')' && depth === 0) { out.push(text.slice(start, i).trim()); return out; } else if (c === ')' || c === '}' || c === ']') depth -= 1;
    else if (c === ',' && depth === 0) { out.push(text.slice(start, i).trim()); start = i + 1; }
  }
  return [];
}

/**
 * Joins the string literals of a Go expression such as `"a "+\n "b"`.
 * @param {string} expr source text of one argument
 * @returns {string|null} the text, or null when the expression holds anything else than literals and plus signs
 */
export function goString(expr) {
  let out = ''; let rest = String(expr).trim(); let any = false;
  while (rest) {
    const m = /^"((?:[^"\\]|\\.)*)"/.exec(rest) || /^`([^`]*)`/.exec(rest);
    if (!m) return null;
    if (rest[0] === '"') { try { out += JSON.parse(`"${m[1]}"`); } catch { return null; } } else out += m[1];
    any = true;
    rest = rest.slice(m[0].length).trim();
    if (!rest) break;
    if (rest[0] !== '+') return null;
    rest = rest.slice(1).trim();
  }
  return any ? out : null;
}

/**
 * The names of all Go programs of the repository.
 * @param {string} repoDir repository root
 * @returns {Map<string, string>} program name to its folder, relative to the repository
 */
export function goPrograms(repoDir) {
  const map = new Map();
  for (const d of CMD_DIRS) {
    const abs = join(repoDir, d);
    if (!existsSync(abs)) continue;
    for (const e of readdirSync(abs, { withFileTypes: true })) if (e.isDirectory()) map.set(e.name, `${d}/${e.name}`);
  }
  return map;
}

/**
 * Reads the options of one program.
 * @param {string} repoDir repository root
 * @param {string} program name of a folder below one of CMD_DIRS, such as "p2preach"
 * @returns {{name: string, kind: string, def: string, help: string, cmd: string, file: string, line: number}[]}
 *          `cmd` is the text given to flag.NewFlagSet above the call in the same function, or '' when there is none
 * @throws {Error} when there is no such program
 */
export function goFlags(repoDir, program) {
  const dir = goPrograms(repoDir).get(program);
  // SECURITY: only a listed program name reaches the file system (CWE-22).
  if (!dir) throw new Error(`there is no Go program named "${String(program).slice(0, 60)}"`);
  const out = [];
  for (const name of readdirSync(join(repoDir, dir)).sort()) {
    if (!name.endsWith('.go') || name.endsWith('_test.go')) continue;
    const file = `${dir}/${name}`; const abs = join(repoDir, file);
    if (statSync(abs).size > MAX_FILE) continue;
    const text = readFileSync(abs, 'utf8').replace(/\r\n/g, '\n');
    // Names of flag sets in this file: the variable of flag.NewFlagSet, a *flag.FlagSet parameter, and the package itself.
    const sets = new Set(['flag']);
    for (const m of text.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\s*:?=\s*flag\.NewFlagSet\(/g)) sets.add(m[1]);
    for (const m of text.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\s+\*flag\.FlagSet\b/g)) sets.add(m[1]);
    // Constants of this file that hold one string, so that `prefix+"name"` can be read as well.
    const consts = new Map([...text.matchAll(/^(?:const\s+|\t)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([a-z0-9-]*)"/gm)].map((m) => [m[1], m[2]]));
    const plain = (expr) => String(expr).replace(/^([A-Za-z_][A-Za-z0-9_]*)\s*\+/, (all, id) => (consts.has(id) ? `${JSON.stringify(consts.get(id))}+` : all));
    // A helper `str := func(p *string, name, usage string) { fs.StringVar(p, prefix+name, "", usage) }` and its calls.
    for (const h of text.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*) := func\(p \*string, name, usage string\) \{ ([A-Za-z_][A-Za-z0-9_]*)\.StringVar\(p, ([A-Za-z_][A-Za-z0-9_]*)\+name, "", usage\) \}/g)) {
      if (!sets.has(h[2]) || !consts.has(h[3])) continue;
      for (const m of text.matchAll(new RegExp(`\\n\\t${h[1]}\\((?=&)`, 'g'))) {
        const list = callArguments(text, m.index + m[0].length); const flag = goString(list[1] || '');
        if (flag) out.push({ name: consts.get(h[3]) + flag, kind: KIND.String, def: '""', help: goString(list[2] || '') ?? '', cmd: '', file, line: text.slice(0, m.index + 1).split('\n').length });
      }
    }
    for (const m of text.matchAll(CALL_RE)) {
      if (!sets.has(m[1])) continue;
      const list = callArguments(text, m.index + m[0].length).map(plain);
      // `Var(value, "name", "help")` and every `…Var(&v, "name", …)` name the option second.
      const at = m[3] || m[2] === 'Var' ? 1 : 0;
      const flag = goString(list[at] || '');
      if (!flag || !/^[a-z0-9][a-z0-9-]*$/i.test(flag)) continue;
      const hasDefault = !['Func', 'BoolFunc', 'Var'].includes(m[2]);
      const def = hasDefault ? String(list[at + 1] || '') : '';
      const helpExpr = list[at + (hasDefault ? 2 : 1)] || '';
      const help = goString(helpExpr) ?? helpExpr.replace(/"\s*\+\s*"/g, '').slice(0, 300);
      const above = text.slice(0, m.index);
      const func = Math.max(above.lastIndexOf('\nfunc '), 0);
      const set = [...above.slice(func).matchAll(/flag\.NewFlagSet\(\s*"([^"]*)"/g)].pop();
      out.push({ name: flag, kind: KIND[m[2]], def, help, cmd: set ? set[1] : '', file, line: above.split('\n').length });
    }
  }
  return out;
}
