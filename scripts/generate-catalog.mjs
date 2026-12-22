#!/usr/bin/env node
// Deterministic generator for the pinned Kubescape framework catalog.
// It fetches the allowlisted framework and control files from the pinned
// regolibrary revision, validates identifiers and writes stable JSON.
//
// Usage:
//   node scripts/generate-catalog.mjs [--revision <sha>] [--out <file>]

import fs from 'node:fs/promises';
import path from 'node:path';

const DEFAULT_REVISION = '87c3605d0c85901a734eb5ae43152c85bcaf4ecb';
const GENERATOR_VERSION = '2.0.0';
const FRAMEWORK_FILES = [
  ['allcontrols', 'allcontrols.json'],
  ['armobest', 'armobest.json'],
  ['cis-v1.10.0', 'cis-v1.10.0.json'],
  ['cis-v1.12.0', 'cis-v1.12.0.json'],
  ['mitre', 'mitre.json'],
  ['nsaframework', 'nsaframework.json'],
  ['security', 'security.json'],
  ['soc2', 'soc2.json'],
  ['devopsbest', 'devopsbest.json'],
  ['ism', 'ism.json'],
  ['agent-runtime-hardening', 'agent-runtime-hardening.json'],
];

function parseArgs(argv) {
  const out = { revision: DEFAULT_REVISION, out: 'pkg/catalog/frameworks.json' };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--revision') {
      out.revision = argv[++i];
    } else if (argv[i] === '--out') {
      out.out = argv[++i];
    } else {
      throw new Error(`unknown argument: ${argv[i]}`);
    }
  }
  return out;
}

async function fetchText(url) {
  let lastErr;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const res = await fetch(url, { headers: { 'user-agent': 'grafana-kubescape-security-catalog-generator' } });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status} for ${url}`);
      }
      return await res.text();
    } catch (err) {
      lastErr = err;
      await new Promise((r) => setTimeout(r, 250 * (attempt + 1)));
    }
  }
  throw lastErr;
}

function rawURL(revision, repoPath) {
  return `https://raw.githubusercontent.com/kubescape/regolibrary/${revision}/${repoPath}`;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const revision = args.revision;
  const frameworkDocs = [];
  const controlIDs = new Set();

  for (const [id, file] of FRAMEWORK_FILES) {
    const repoPath = `frameworks/${file}`;
    const doc = JSON.parse(await fetchText(rawURL(revision, repoPath)));
    if (!doc.name || !Array.isArray(doc.activeControls)) {
      throw new Error(`invalid framework document ${repoPath}`);
    }
    const controlNames = {};
    const controls = [];
    for (const entry of doc.activeControls) {
      const controlID = entry?.controlID;
      if (typeof controlID !== 'string' || controlID.length === 0) {
        throw new Error(`invalid control entry in ${repoPath}`);
      }
      controls.push(controlID);
      controlIDs.add(controlID);
      const patchName = entry?.patch?.name;
      if (typeof patchName === 'string' && patchName.trim().length > 0) {
        if (controlNames[controlID] && controlNames[controlID] !== patchName.trim()) {
          throw new Error(`conflicting patch names for ${controlID} in ${repoPath}`);
        }
        controlNames[controlID] = patchName.trim();
      }
    }
    const sortedUnique = [...new Set(controls)].sort();
    if (sortedUnique.length !== controls.length) {
      throw new Error(`duplicate control ID in ${repoPath}`);
    }
    frameworkDocs.push({
      id,
      name: String(doc.name),
      description: String(doc.description ?? ''),
      sourcePath: repoPath,
      controls: sortedUnique,
      controlNames: Object.fromEntries(Object.keys(controlNames).sort().map((k) => [k, controlNames[k]])),
    });
  }

  const controlMetadata = {};
  const ids = [...controlIDs].sort();
  const concurrency = 12;
  let next = 0;
  async function worker() {
    while (next < ids.length) {
      const idx = next++;
      const controlID = ids[idx];
      // Files are named C-0001-<slug>.json. Use GitHub tree API once to avoid guessing slugs.
      void controlID;
    }
  }
  // Resolve the allowlist of control files from the pinned tree.
  const treeURL = `https://api.github.com/repos/kubescape/regolibrary/git/trees/${revision}?recursive=1`;
  const treeRes = await fetch(treeURL, { headers: { 'user-agent': 'grafana-kubescape-security-catalog-generator' } });
  if (!treeRes.ok) {
    throw new Error(`unable to fetch repository tree: HTTP ${treeRes.status}`);
  }
  const tree = await treeRes.json();
  if (tree.truncated) {
    throw new Error('repository tree response was truncated');
  }
  const controlFiles = new Map();
  for (const item of tree.tree ?? []) {
    if (item.type !== 'blob' || !item.path.startsWith('controls/') || !item.path.endsWith('.json')) {
      continue;
    }
    const match = /^controls\/(C-\d+)-[^/]+\.json$/.exec(item.path);
    if (match) {
      controlFiles.set(match[1], item.path);
    }
  }
  for (const id of ids) {
    if (!controlFiles.has(id)) {
      throw new Error(`no control file found for ${id}`);
    }
  }

  const queue = [...ids];
  async function runWorker() {
    while (queue.length > 0) {
      const id = queue.shift();
      const repoPath = controlFiles.get(id);
      const doc = JSON.parse(await fetchText(rawURL(revision, repoPath)));
      if (doc.controlID !== id) {
        throw new Error(`control ID mismatch in ${repoPath}: ${doc.controlID}`);
      }
      if (typeof doc.name !== 'string' || doc.name.trim().length === 0) {
        throw new Error(`control ${id} missing name`);
      }
      const meta = {
        controlID: id,
        name: doc.name.trim(),
        description: typeof doc.description === 'string' ? doc.description : '',
        longDescription: typeof doc.long_description === 'string' ? doc.long_description : '',
        remediation: typeof doc.remediation === 'string' ? doc.remediation : '',
        rulesNames: Array.isArray(doc.rulesNames)
          ? doc.rulesNames.filter((x) => typeof x === 'string' && x.length > 0)
          : [],
        references: Array.isArray(doc.references)
          ? doc.references.filter((x) => typeof x === 'string' && x.length > 0)
          : [],
      };
      controlMetadata[id] = meta;
    }
  }
  await Promise.all(Array.from({ length: concurrency }, runWorker));

  const sortedControls = Object.fromEntries(Object.keys(controlMetadata).sort().map((k) => [k, controlMetadata[k]]));
  const catalog = {
    source: 'kubescape/regolibrary',
    revision,
    sourcePath: 'frameworks',
    generatorVersion: GENERATOR_VERSION,
    generatedAt: '2026-12-22T00:00:00Z',
    frameworks: frameworkDocs,
    controls: sortedControls,
  };
  const serialized = JSON.stringify(catalog, null, 2) + '\n';
  const outPath = path.resolve(args.out);
  await fs.mkdir(path.dirname(outPath), { recursive: true });
  await fs.writeFile(outPath, serialized, 'utf8');
  console.log(`wrote ${outPath}: ${frameworkDocs.length} frameworks, ${Object.keys(sortedControls).length} controls`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
