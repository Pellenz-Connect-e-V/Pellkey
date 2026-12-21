// Collects the licence texts of everything that ends up in PellKey into src/licenses.txt.
//   npm run licenses
// Needs: cargo (the crates' own licence files come from the local registry), npm install.
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const TARGET = 'x86_64-pc-windows-msvc';
const meta = JSON.parse(execFileSync('cargo', ['metadata', '--format-version', '1', '--locked', '--filter-platform', TARGET, '--manifest-path', 'src-tauri/Cargo.toml'], { maxBuffer: 1 << 28 }));

// Only what is linked into the app: no build or test dependencies.
const nodes = new Map(meta.resolve.nodes.map((n) => [n.id, n]));
const used = new Set();
const walk = (id) => {
  if (used.has(id)) return;
  used.add(id);
  for (const d of nodes.get(id).deps) if (d.dep_kinds.some((k) => k.kind === null)) walk(d.pkg);
};
walk(meta.resolve.root);
const crates = meta.packages.filter((p) => used.has(p.id) && p.id !== meta.resolve.root);

const isLicence = (f) => /^(licen[cs]e|copying|notice|copyright|unlicense)/i.test(f) && !/\.(rs|toml|py|html)$/i.test(f);
const read = (f) => fs.readFileSync(f, 'utf8').replace(/\r\n?/g, '\n').replace(/[ \t]+$/gm, '').trim();
const texts = new Map(); // text -> names
const add = (text, name) => { if (text) texts.set(text, [...(texts.get(text) || []), name]); };
const missing = [];
for (const p of crates) {
  const dir = path.dirname(p.manifest_path);
  const files = fs.readdirSync(dir).filter((f) => isLicence(f) && fs.statSync(path.join(dir, f)).isFile());
  if (p.license_file && !files.includes(p.license_file)) files.push(p.license_file);
  if (!files.length) missing.push(p);
  for (const f of files) add(read(path.join(dir, f)), `${p.name} ${p.version}`);
}
const icons = 'node_modules/@phosphor-icons/core';
add(read(path.join(icons, 'LICENSE')), `Phosphor Icons ${JSON.parse(fs.readFileSync(`${icons}/package.json`)).version}`);
add(read('src/fonts/OFL.txt'), 'Schriften Geist und Geist Mono');

const line = '='.repeat(78);
let out = `Lizenzen der in PellKey verwendeten Software

PellKey selbst steht unter der MIT-Lizenz, © 2026 Pellenz Connect e.V.
Der Quellcode von PellKey: https://github.com/Pellenz-Connect-e-V/Pellkey
Der Quellcode der Rust-Bibliotheken: https://crates.io/crates/<Name>/<Version>

${line}
Übersicht
${line}

${crates.map((p) => `${p.name} ${p.version}: ${p.license || 'siehe Text'}${p.authors.length ? `, ${p.authors.map((a) => a.replace(/\s*<[^>]*>/, '')).join(', ')}` : ''}`).sort().join('\n')}
`;
if (missing.length) out += `\nOhne eigene Lizenzdatei im Paket, es gilt der Text der genannten Lizenz weiter unten:\n${missing.map((p) => p.name).sort().join(', ')}\n`;
for (const [text, names] of [...texts].sort((a, b) => b[1].length - a[1].length || a[1][0].localeCompare(b[1][0]))) {
  out += `\n${line}\n${[...new Set(names)].join(', ')}\n${line}\n\n${text}\n`;
}
fs.writeFileSync('src/licenses.txt', out);
const plain = [...new Set(missing.map((p) => p.license))];
console.log(`${crates.length} Pakete, ${texts.size} Texte, ${(out.length / 1024).toFixed(0)} KB. Ohne Datei: ${missing.length} (${plain.join('; ')})`);
for (const [n, re] of [['MIT', /Permission is hereby granted, free of charge/], ['Apache-2.0', /Apache License\s+Version 2\.0/], ['MPL-2.0', /Mozilla Public License Version 2\.0/i], ['LGPL-2', /GNU (LESSER|LIBRARY) GENERAL PUBLIC LICENSE\s+Version 2/i], ['BSD-3', /Neither the name/i], ['Zlib', /provided 'as-is'/], ['OFL', /SIL OPEN FONT LICENSE/i]]) {
  if (!re.test(out)) { console.error(`Text fehlt: ${n}`); process.exitCode = 1; }
}
