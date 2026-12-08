import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const ROOT_DIR = process.cwd();
const OUT_DIR = path.resolve(ROOT_DIR, 'out');

const ARTIFACT_CANDIDATES = [
  'out/cli/index.js',
  'out/main/index.js',
  'out/preload/index.js',
];

function sha256File(filePath) {
  const buf = fs.readFileSync(filePath);
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function getGitCommit() {
  try {
    return execFileSync('git', ['rev-parse', 'HEAD'], {
      cwd: ROOT_DIR,
      stdio: ['ignore', 'pipe', 'ignore'],
      encoding: 'utf8',
    }).trim();
  } catch {
    return 'unknown';
  }
}

function getBuildTimestamp() {
  const epoch = process.env.SOURCE_DATE_EPOCH;
  if (epoch && /^\d+$/.test(epoch)) {
    return new Date(Number(epoch) * 1000).toISOString();
  }
  return new Date().toISOString();
}

const pkg = JSON.parse(fs.readFileSync(path.resolve(ROOT_DIR, 'package.json'), 'utf8'));
const existingArtifacts = ARTIFACT_CANDIDATES.filter((rel) => fs.existsSync(path.resolve(ROOT_DIR, rel))).sort();

if (existingArtifacts.length === 0) {
  console.error('No built artifacts found under out/. Run "npm run build" before generating provenance.');
  process.exit(1);
}

fs.mkdirSync(OUT_DIR, { recursive: true });

const subjects = existingArtifacts.map((rel) => {
  const abs = path.resolve(ROOT_DIR, rel);
  return {
    name: rel.replace(/\\/g, '/'),
    digest: { sha256: sha256File(abs) },
  };
});

const sumsContent = `${subjects.map((s) => `${s.digest.sha256}  ${s.name}`).join('\n')}\n`;
const sumsPath = path.join(OUT_DIR, 'SHA256SUMS');
fs.writeFileSync(sumsPath, sumsContent, 'utf8');

const timestamp = getBuildTimestamp();
const gitCommit = getGitCommit();

const statement = {
  _type: 'https://in-toto.io/Statement/v1',
  subject: subjects,
  predicateType: 'https://slsa.dev/provenance/v1',
  predicate: {
    buildDefinition: {
      buildType: 'https://karo.bhaaratxa.com/slsa/npm-build/v1',
      externalParameters: {
        packageName: pkg.name,
        packageVersion: pkg.version,
        nodeVersion: process.versions.node,
        platform: process.platform,
        arch: process.arch,
      },
      internalParameters: {
        authenticodeSigned: false,
      },
      resolvedDependencies: [
        {
          uri: 'git+https://github.com/GrooveXlabs/karo',
          digest: { gitCommit },
        },
      ],
    },
    runDetails: {
      builder: {
        id: 'https://karo.bhaaratxa.com/builders/local-reproducible/v1',
      },
      metadata: {
        invocationId: `karo-${pkg.version}-${gitCommit.slice(0, 12)}`,
        startedOn: timestamp,
        finishedOn: timestamp,
      },
    },
  },
};

const provenancePath = path.join(OUT_DIR, 'provenance.intoto.jsonl');
fs.writeFileSync(provenancePath, `${JSON.stringify(statement)}\n`, 'utf8');

console.log(`Generated ${sumsPath} (${subjects.length} artifact(s)) and ${provenancePath}`);
