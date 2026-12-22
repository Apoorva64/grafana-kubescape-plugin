#!/usr/bin/env node
// Deterministic generator for the Kubescape Storage v1beta1 base types.
// It consumes the pinned OpenAPI/CRD schema snapshot served by the in-cluster
// aggregated storage API and emits JSON-tagged Go structs for the six sources
// used by the plugin.
//
// Usage:
//   node scripts/generate-storage-types.mjs [--spec <file>] [--out <file>]

import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

const DEFAULT_SPEC = 'pkg/kubescape/storagev1beta1/schema.json';
const DEFAULT_OUT = 'pkg/kubescape/storagev1beta1/types.gen.go';
const GENERATOR_VERSION = '1.0.0';

const STORAGE_PREFIX = 'com.github.kubescape.storage.pkg.apis.softwarecomposition.v1beta1.';
const STORAGE_ROOTS = [
  'VulnerabilityManifest',
  'VulnerabilityManifestList',
  'VulnerabilityManifestSummary',
  'VulnerabilityManifestSummaryList',
  'VulnerabilitySummary',
  'VulnerabilitySummaryList',
  'WorkloadConfigurationScan',
  'WorkloadConfigurationScanList',
  'WorkloadConfigurationScanSummary',
  'WorkloadConfigurationScanSummaryList',
  'ConfigurationScanSummary',
  'ConfigurationScanSummaryList',
];

// Kubernetes meta types are reused instead of being regenerated locally.
const EXTERNAL_TYPES = new Map([
  [
    'io.k8s.apimachinery.pkg.apis.meta.v1.ObjectMeta',
    { expression: 'metav1.ObjectMeta', importName: 'metav1', importPath: 'k8s.io/apimachinery/pkg/apis/meta/v1' },
  ],
  [
    'io.k8s.apimachinery.pkg.apis.meta.v1.ListMeta',
    { expression: 'metav1.ListMeta', importName: 'metav1', importPath: 'k8s.io/apimachinery/pkg/apis/meta/v1' },
  ],
  [
    'io.k8s.apimachinery.pkg.apis.meta.v1.Time',
    { expression: 'metav1.Time', importName: 'metav1', importPath: 'k8s.io/apimachinery/pkg/apis/meta/v1' },
  ],
]);

// Common initialisms keep generated Go names idiomatic without changing JSON.
const INITIALISMS = new Map([
  ['api', 'API'],
  ['cpe', 'CPE'],
  ['cpes', 'CPEs'],
  ['cve', 'CVE'],
  ['cves', 'CVEs'],
  ['cvss', 'CVSS'],
  ['id', 'ID'],
  ['ids', 'IDs'],
  ['os', 'OS'],
  ['purl', 'PURL'],
  ['uid', 'UID'],
  ['url', 'URL'],
  ['urls', 'URLs'],
]);

function parseArgs(argv) {
  const out = { spec: DEFAULT_SPEC, out: DEFAULT_OUT };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--spec') {
      out.spec = argv[++i];
    } else if (argv[i] === '--out') {
      out.out = argv[++i];
    } else {
      throw new Error(`unknown argument: ${argv[i]}`);
    }
  }
  return out;
}

function schemaPath(ref) {
  if (!ref.startsWith('#/components/schemas/')) {
    throw new Error(`unsupported $ref: ${ref}`);
  }
  return ref.slice('#/components/schemas/'.length);
}

function unwrap(schema) {
  if (schema && Array.isArray(schema.allOf)) {
    if (schema.allOf.length !== 1) {
      throw new Error('only single-element allOf wrappers are supported');
    }
    return unwrap(schema.allOf[0]);
  }
  return schema;
}

function refsIn(schema) {
  const refs = [];
  if (!schema || typeof schema !== 'object') {
    return refs;
  }
  if (typeof schema.$ref === 'string') {
    refs.push(schemaPath(schema.$ref));
    return refs;
  }
  for (const key of ['properties']) {
    for (const value of Object.values(schema[key] ?? {})) {
      refs.push(...refsIn(value));
    }
  }
  if (schema.items && typeof schema.items === 'object') {
    refs.push(...refsIn(schema.items));
  }
  if (schema.additionalProperties && typeof schema.additionalProperties === 'object') {
    refs.push(...refsIn(schema.additionalProperties));
  }
  for (const key of ['allOf', 'anyOf', 'oneOf']) {
    for (const value of schema[key] ?? []) {
      refs.push(...refsIn(value));
    }
  }
  return refs;
}

function collectReachable(schemas) {
  const reachable = new Set();
  const queue = STORAGE_ROOTS.map((name) => STORAGE_PREFIX + name);
  while (queue.length > 0) {
    const name = queue.pop();
    if (reachable.has(name) || EXTERNAL_TYPES.has(name)) {
      continue;
    }
    const schema = schemas[name];
    if (!schema) {
      throw new Error(`schema not found: ${name}`);
    }
    reachable.add(name);
    for (const ref of refsIn(schema)) {
      if (!reachable.has(ref) && !EXTERNAL_TYPES.has(ref)) {
        queue.push(ref);
      }
    }
  }
  return [...reachable].sort();
}

function localTypeName(schemaName) {
  if (!schemaName.startsWith(STORAGE_PREFIX)) {
    throw new Error(`unexpected local schema: ${schemaName}`);
  }
  return schemaName.slice(STORAGE_PREFIX.length);
}

function splitWords(key) {
  return key
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/[^A-Za-z0-9]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter(Boolean);
}

function goFieldName(key) {
  const words = splitWords(key);
  const out = words
    .map((word) => {
      const lower = word.toLowerCase();
      if (INITIALISMS.has(lower)) {
        return INITIALISMS.get(lower);
      }
      return lower.charAt(0).toUpperCase() + lower.slice(1);
    })
    .join('');
  if (!/^[A-Z][A-Za-z0-9]*$/.test(out)) {
    throw new Error(`invalid Go field name for ${key}: ${out}`);
  }
  return out;
}

function isScalarSchema(schema) {
  const resolved = unwrap(schema);
  return ['string', 'integer', 'number', 'boolean'].includes(resolved.type);
}

function isPointerWorthy(schema) {
  const resolved = unwrap(schema);
  if (typeof resolved.$ref === 'string') {
    return true;
  }
  if (isScalarSchema(schema)) {
    if (resolved.type === 'string' && resolved.format === 'byte') {
      return false;
    }
    return true;
  }
  if (resolved.type === 'object' && resolved.properties) {
    return true;
  }
  return false;
}

function goTypeExpression(schema, context) {
  const resolved = unwrap(schema);
  if (typeof resolved.$ref === 'string') {
    const name = schemaPath(resolved.$ref);
    if (EXTERNAL_TYPES.has(name)) {
      const ext = EXTERNAL_TYPES.get(name);
      context.imports.set(ext.importName, ext.importPath);
      return ext.expression;
    }
    return localTypeName(name);
  }
  if (resolved['x-kubernetes-preserve-unknown-fields'] && !resolved.type) {
    return 'any';
  }
  switch (resolved.type) {
    case 'string':
      return resolved.format === 'byte' ? '[]byte' : 'string';
    case 'integer':
      return resolved.format === 'int32' ? 'int32' : 'int64';
    case 'number':
      return 'float64';
    case 'boolean':
      return 'bool';
    case 'array': {
      if (!resolved.items) {
        throw new Error('array schema missing items');
      }
      return `[]${goTypeExpression(resolved.items, context)}`;
    }
    case 'object': {
      if (resolved.additionalProperties && typeof resolved.additionalProperties === 'object') {
        return `map[string]${goTypeExpression(resolved.additionalProperties, context)}`;
      }
      if (resolved.properties) {
        throw new Error('inline object schema is not expected in the storage API');
      }
      return 'struct{}';
    }
    default:
      if (resolved['x-kubernetes-preserve-unknown-fields']) {
        return 'any';
      }
      if (Object.keys(resolved).length === 0) {
        return 'any';
      }
      throw new Error(`unsupported schema: ${JSON.stringify(resolved).slice(0, 120)}`);
  }
}

function generateStruct(name, schema, context) {
  const resolved = unwrap(schema);
  if (resolved.type !== 'object' && resolved.type !== undefined) {
    throw new Error(`top-level schema ${name} is not an object`);
  }
  const required = new Set(resolved.required ?? []);
  const properties = resolved.properties ?? {};
  const seenFields = new Map();
  const lines = [`type ${localTypeName(name)} struct {`];
  for (const key of Object.keys(properties).sort()) {
    const property = properties[key];
    const fieldName = goFieldName(key);
    if (seenFields.has(fieldName)) {
      throw new Error(`field name collision in ${name}: ${fieldName} (${seenFields.get(fieldName)} and ${key})`);
    }
    seenFields.set(fieldName, key);
    let typeExpr = goTypeExpression(property, context);
    if (!required.has(key) && isPointerWorthy(property) && !typeExpr.startsWith('*')) {
      typeExpr = `*${typeExpr}`;
    }
    lines.push(`\t${fieldName} ${typeExpr} \`json:"${key}"\``);
  }
  lines.push('}');
  return lines.join('\n');
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const raw = await fs.readFile(args.spec);
  const spec = JSON.parse(raw.toString('utf8'));
  const schemas = spec.components?.schemas;
  if (!schemas || typeof schemas !== 'object') {
    throw new Error('spec has no components.schemas');
  }
  const names = collectReachable(schemas);
  const context = { imports: new Map() };
  const blocks = [];
  for (const name of names) {
    blocks.push(generateStruct(name, schemas[name], context));
  }
  const digest = crypto.createHash('sha256').update(raw).digest('hex');
  const imports = [...context.imports.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([importName, importPath]) => `\t${importName} "${importPath}"`);
  const output = [
    '// Code generated by scripts/generate-storage-types.mjs; DO NOT EDIT.',
    `// Generator version: ${GENERATOR_VERSION}`,
    `// Source schema: ${spec.source?.endpoint ?? 'OpenAPI v3'} (sha256 ${digest})`,
    '// Source group/version: spdx.softwarecomposition.kubescape.io/v1beta1',
    '',
    'package storagev1beta1',
    '',
    ...(imports.length > 0 ? ['import (', ...imports, ')', ''] : []),
    ...blocks.flatMap((block, i) => (i === blocks.length - 1 ? [block] : [block, ''])),
    '',
  ].join('\n');
  await fs.mkdir(path.dirname(args.out), { recursive: true });
  await fs.writeFile(args.out, output);
  process.stderr.write(`generated ${names.length} types from ${args.spec} -> ${args.out}\n`);
}

main().catch((err) => {
  console.error(err.message);
  process.exitCode = 1;
});
