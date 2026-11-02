/**
 * The public API of @nexifuse/sdk as a reviewed snapshot (packages/sdk/api-surface.json):
 * every export of src/index.ts with its kind and type, as the TypeScript compiler sees it.
 * A pull request that changes the API changes this file, so the change is reviewed on
 * purpose, and semver is enforced: removing or changing an export (or adding a required
 * member to an interface callers implement) is breaking and needs a major version bump.
 * Every export must also carry a doc comment: it is what the TypeDoc reference shows.
 *
 *   --check   fail if the snapshot is stale or was taken at another version, or an export
 *             has no doc comment (CI)
 *   --update  rewrite it; refuses a breaking change without a major bump, unless
 *             --allow-breaking is also given (say why in the pull request)
 *
 * Usage: npx tsx scripts/api-surface.mts --check | --update [--allow-breaking]
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const SDK = path.join(ROOT, 'packages', 'sdk');
const SNAPSHOT = path.join(SDK, 'api-surface.json');
const SCHEMA = 'nexifuse.api-surface/v1';

export interface Entry {
  kind: string;
  /** one line per signature or member, in a stable order. */
  shape: string[];
}
export interface Snapshot {
  schema: typeof SCHEMA;
  package: string;
  version: string;
  typescript: string;
  entries: Record<string, Entry>;
}

const NODE_FLAGS: ts.NodeBuilderFlags = ts.NodeBuilderFlags.NoTruncation | ts.NodeBuilderFlags.UseAliasDefinedOutsideCurrentScope | ts.NodeBuilderFlags.IgnoreErrors;
const printer = ts.createPrinter({ removeComments: true });
const scratch = ts.createSourceFile('api.ts', '', ts.ScriptTarget.Latest);
const print = (n: ts.Node) => printer.printNode(ts.EmitHint.Unspecified, n, scratch).replace(/\s+/g, ' ');

/**
 * Union and intersection members in a fixed order. The compiler prints them in the order
 * it happened to create the member types, which shifts with unrelated edits; without this
 * a reordered `"C" | "R"` would read as a changed, so breaking, API.
 */
const canonicalOrder: ts.TransformerFactory<ts.Node> = (ctx) => {
  const visit = (node: ts.Node): ts.Node => {
    const n = ts.visitEachChild(node, visit, ctx);
    if (ts.isUnionTypeNode(n) || ts.isIntersectionTypeNode(n)) {
      const types = ctx.factory.createNodeArray([...n.types].sort((a, b) => (print(a) < print(b) ? -1 : print(a) > print(b) ? 1 : 0)));
      return ts.isUnionTypeNode(n) ? ctx.factory.updateUnionTypeNode(n, types) : ctx.factory.updateIntersectionTypeNode(n, types);
    }
    return n;
  };
  return (root) => visit(root);
};
const printCanonical = (n: ts.Node) => print(ts.transform(n, [canonicalOrder]).transformed[0]!);

let cached: { snapshot: Snapshot; undocumented: string[] } | undefined;

/** Read the API from the sources (once per process: building the program takes a second or two). */
export function currentSurface(): Snapshot {
  return (cached ??= readSurface()).snapshot;
}

/** Exports with no doc comment, by name. */
export function undocumentedExports(): string[] {
  return (cached ??= readSurface()).undocumented;
}

function readSurface(): { snapshot: Snapshot; undocumented: string[] } {
  const parsed = ts.getParsedCommandLineOfConfigFile(path.join(SDK, 'tsconfig.json'), {}, {
    ...ts.sys,
    onUnRecoverableConfigFileDiagnostic: (d) => { throw new Error(ts.flattenDiagnosticMessageText(d.messageText, '\n')); },
  });
  if (!parsed) throw new Error('cannot read packages/sdk/tsconfig.json');
  const program = ts.createProgram({ rootNames: parsed.fileNames, options: parsed.options });
  const checker = program.getTypeChecker();
  const index = program.getSourceFile(path.join(SDK, 'src', 'index.ts'));
  const moduleSymbol = index && checker.getSymbolAtLocation(index);
  if (!moduleSymbol) throw new Error('cannot resolve packages/sdk/src/index.ts');

  const str = (t: ts.Type, at?: ts.Node, extra = ts.NodeBuilderFlags.None) => {
    const node = checker.typeToTypeNode(t, at, NODE_FLAGS | extra);
    if (!node) throw new Error(`api-surface: cannot print type ${checker.typeToString(t)}`);
    return printCanonical(node);
  };
  /** A signature as `(a: A, b?: B) => R`. */
  const sig = (sg: ts.Signature, at: ts.Node) => {
    const node = checker.signatureToSignatureDeclaration(sg, ts.SyntaxKind.FunctionType, at, NODE_FLAGS);
    if (!node) throw new Error('api-surface: cannot print a signature');
    return printCanonical(node);
  };
  const isPublic = (s: ts.Symbol) => {
    const d = s.valueDeclaration ?? s.declarations?.[0];
    if (!d) return true;
    if (s.name.startsWith('#') || s.name.startsWith('__')) return false;
    return (ts.getCombinedModifierFlags(d) & (ts.ModifierFlags.Private | ts.ModifierFlags.Protected)) === 0;
  };
  const member = (s: ts.Symbol, at: ts.Node) => {
    const d = s.valueDeclaration ?? s.declarations?.[0];
    const readonly = d && (ts.getCombinedModifierFlags(d) & ts.ModifierFlags.Readonly) !== 0;
    const optional = (s.flags & ts.SymbolFlags.Optional) !== 0;
    return `${readonly ? 'readonly ' : ''}${s.name}${optional ? '?' : ''}: ${str(checker.getTypeOfSymbolAtLocation(s, d ?? at), d ?? at)}`;
  };
  const membersOf = (t: ts.Type, at: ts.Node) => [
    ...t.getCallSignatures().map((sg) => `call ${sig(sg, at)}`),
    ...t.getConstructSignatures().map((sg) => `new ${sig(sg, at)}`),
    ...checker.getIndexInfosOfType(t).map((i) => `[key: ${str(i.keyType)}]: ${str(i.type)}`),
    ...checker.getPropertiesOfType(t).filter(isPublic).map((p) => member(p, at)).sort(),
  ];
  const typeParams = (d: ts.Declaration | undefined) => {
    const tps = d && (d as ts.InterfaceDeclaration).typeParameters;
    return tps?.length ? [`<${tps.map((tp) => tp.getText()).join(', ')}>`] : [];
  };

  const entries: Record<string, Entry> = {};
  const undocumented: string[] = [];
  for (const exported of checker.getExportsOfModule(moduleSymbol)) {
    const s = exported.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(exported) : exported;
    if (s.getDocumentationComment(checker).length === 0) undocumented.push(exported.name);
    const decl = s.valueDeclaration ?? s.declarations?.[0];
    const at = decl ?? index;
    const f = s.flags;
    let entry: Entry;
    if (f & ts.SymbolFlags.Class) {
      const instance = checker.getDeclaredTypeOfSymbol(s);
      const statics = checker.getTypeOfSymbolAtLocation(s, at);
      entry = {
        kind: 'class',
        shape: [
          ...typeParams(decl),
          ...statics.getConstructSignatures().map((sg) => `new ${sig(sg, at)}`),
          ...checker.getPropertiesOfType(statics).filter((p) => p.name !== 'prototype' && isPublic(p)).map((p) => `static ${member(p, at)}`).sort(),
          ...checker.getPropertiesOfType(instance).filter(isPublic).map((p) => member(p, at)).sort(),
        ],
      };
    } else if (f & ts.SymbolFlags.Interface) {
      entry = { kind: 'interface', shape: [...typeParams(decl), ...membersOf(checker.getDeclaredTypeOfSymbol(s), at)] };
    } else if (f & ts.SymbolFlags.TypeAlias) {
      entry = { kind: 'type', shape: [...typeParams(decl), str(checker.getDeclaredTypeOfSymbol(s), at, ts.NodeBuilderFlags.InTypeAlias)] };
    } else if (f & ts.SymbolFlags.Function) {
      const sigs = checker.getTypeOfSymbolAtLocation(s, at).getCallSignatures();
      entry = { kind: 'function', shape: sigs.map((sg) => sig(sg, at)) };
    } else if (f & ts.SymbolFlags.Variable) {
      entry = { kind: 'const', shape: [str(checker.getTypeOfSymbolAtLocation(s, at), at)] };
    } else {
      // An enum, namespace or anything else new: describe it here rather than let its
      // changes go unseen.
      throw new Error(`api-surface: export ${exported.name} is of a kind this script does not describe yet`);
    }
    entries[exported.name] = entry;
  }

  const pkg = JSON.parse(fs.readFileSync(path.join(SDK, 'package.json'), 'utf8')) as { name: string; version: string };
  const sorted = Object.fromEntries(Object.entries(entries).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
  return {
    snapshot: { schema: SCHEMA, package: pkg.name, version: pkg.version, typescript: ts.version, entries: sorted },
    undocumented: undocumented.sort(),
  };
}

export interface Changes {
  added: string[];
  removed: string[];
  /** changed in a way existing callers or implementers can break on. */
  breaking: string[];
  /** changed compatibly: optional interface members added. */
  compatible: string[];
}

/** Classify the difference between two snapshots. */
export function compare(before: Snapshot, after: Snapshot): Changes {
  const c: Changes = { added: [], removed: [], breaking: [], compatible: [] };
  for (const name of Object.keys(before.entries)) if (!(name in after.entries)) c.removed.push(name);
  for (const [name, now] of Object.entries(after.entries)) {
    const was = before.entries[name];
    if (!was) { c.added.push(name); continue; }
    if (JSON.stringify(was) === JSON.stringify(now)) continue;
    const onlyOptionalAdded =
      was.kind === now.kind && now.kind === 'interface' &&
      was.shape.every((line) => now.shape.includes(line)) &&
      now.shape.filter((line) => !was.shape.includes(line)).every((line) => /^(readonly )?[\w$]+\?: /.test(line));
    (onlyOptionalAdded ? c.compatible : c.breaking).push(name);
  }
  return c;
}

const major = (v: string) => Number(v.split('.')[0]);

/** The committed snapshot, or null when there is none yet. */
function readSnapshot(file: string): Snapshot | null {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8')) as Snapshot;
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw e;
  }
}

export function main(argv: string[], snapshotPath = SNAPSHOT, undocumented = undocumentedExports()): number {
  const mode = argv.includes('--update') ? 'update' : argv.includes('--check') ? 'check' : null;
  if (!mode) { console.error('usage: api-surface.mts --check | --update [--allow-breaking]'); return 2; }
  const now = currentSurface();
  const before = readSnapshot(snapshotPath);
  const shown = path.relative(ROOT, snapshotPath);
  const changes = before ? compare(before, now) : null;
  const report = (c: Changes) => {
    for (const [label, names] of [['added', c.added], ['compatible', c.compatible], ['BREAKING (removed)', c.removed], ['BREAKING (changed)', c.breaking]] as const) {
      if (names.length) console.log(`  ${label}: ${names.join(', ')}`);
    }
  };

  if (mode === 'check') {
    if (!before) { console.error(`::error::${shown} is missing; run: npx tsx scripts/api-surface.mts --update`); return 1; }
    const stale = JSON.stringify(before.entries) !== JSON.stringify(now.entries);
    if (stale || before.version !== now.version) {
      console.error(`::error::the public API snapshot is out of date (${stale ? 'the exports changed' : `taken at ${before.version}, package is ${now.version}`}).`);
      if (changes) report(changes);
      console.error(`Run: npx tsx scripts/api-surface.mts --update, and commit ${shown}`);
      return 1;
    }
    if (undocumented.length > 0) {
      console.error(`::error::${undocumented.length} public export(s) have no doc comment: ${undocumented.join(', ')}`);
      return 1;
    }
    console.log(`public API matches the snapshot: ${Object.keys(now.entries).length} exports at ${now.version}, all documented`);
    return 0;
  }

  if (before && changes) {
    report(changes);
    const breaking = changes.removed.length + changes.breaking.length > 0;
    if (breaking && major(now.version) <= major(before.version) && !argv.includes('--allow-breaking')) {
      console.error(`::error::breaking API change at ${now.version} (snapshot taken at ${before.version}): bump the major version of packages/sdk, or revert.`);
      return 1;
    }
  }
  fs.writeFileSync(snapshotPath, `${JSON.stringify(now, null, 1)}\n`);
  console.log(`wrote ${shown}: ${Object.keys(now.entries).length} exports at ${now.version}`);
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
