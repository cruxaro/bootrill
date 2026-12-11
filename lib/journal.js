import { randomUUID } from 'node:crypto';
import { mkdir, open, link, readdir, unlink, lstat } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { digest, fields, readBounded, requireCondition, MAX_ARTIFACT_BYTES, matchesArtifact } from './manifest.js';

const MAX_RECORD_BYTES = 96 * 1024;
const MAX_RECORDS = 4096;
const MAX_JOURNAL_BYTES = 32 * 1024 * 1024;
const emptyHash = '0'.repeat(64);
const recordName = sequence => String(sequence).padStart(8, '0') + '.json';
const pathFor = dir => join(resolve(dir), 'journal');

export async function readJournal(dir, project, { missing = false } = {}) {
  const path = pathFor(dir);
  let names;
  try {
    await checkDirectory(resolve(dir));
    await checkDirectory(path);
    names = await readdir(path);
  }
  catch (error) {
    if (missing && error.code === 'ENOENT') return { state: project(null, null).state, records: [], totalBytes: 0 };
    if (error.code === 'ENOENT') throw new Error('Workspace has no journal. Initialize it first.');
    throw error;
  }
  const files = names.filter(name => /^\d{8}\.json$/.test(name)).sort();
  requireCondition(files.length <= MAX_RECORDS, 'Journal exceeds its revision limit.');
  let state = project(null, null).state;
  let hash = emptyHash;
  let totalBytes = 0;
  const records = [];
  for (const [index, name] of files.entries()) {
    const sequence = index + 1;
    requireCondition(name === recordName(sequence), 'Journal is missing revision ' + sequence + '.');
    const bytes = await readBounded(join(path, name), MAX_RECORD_BYTES);
    totalBytes += bytes.length;
    requireCondition(totalBytes <= MAX_JOURNAL_BYTES, 'Journal exceeds its byte limit.');
    const record = JSON.parse(bytes.toString('utf8'));
    fields(record, ['sequence', 'previous', 'event', 'effects', 'hash'], 'Journal record');
    const { event, effects } = record;
    const body = { sequence, previous: hash, event, effects };
    requireCondition(record.sequence === sequence && record.previous === hash &&
      record.hash === digest(JSON.stringify(body)), 'Journal hash check failed at revision ' + sequence + '.');
    const projection = project(state, event);
    requireCondition(isDeepStrictEqual(effects, projection.effects), 'Journal effects diverge at revision ' + sequence + '.');
    state = projection.state;
    hash = record.hash;
    records.push(record);
  }
  requireCondition(missing || records.length > 0, 'Workspace is empty. Initialize it first.');
  return { state, records, totalBytes };
}

async function checkDirectory(path) {
  requireCondition((await lstat(path)).isDirectory(), 'Use real directories for the workspace and journal.');
}

async function privateDirectory(path) {
  try { await mkdir(path, { mode: 0o700 }); }
  catch (error) {
    if (error.code !== 'EEXIST') throw error;
    await checkDirectory(path);
  }
  await syncDir(dirname(path));
}

async function syncDir(path) {
  const directory = await open(path, 'r');
  try { await directory.sync(); }
  finally { await directory.close(); }
}

async function publish(path, name, bytes) {
  const temporary = join(path, '.pending-' + randomUUID());
  const file = await open(temporary, 'wx', 0o600);
  try {
    try {
      await file.writeFile(bytes);
      await file.sync();
    } finally { await file.close(); }
    try { await link(temporary, join(path, name)); }
    catch (error) {
      if (error.code === 'EEXIST') return false;
      throw error;
    }
    await syncDir(path);
    return true;
  } finally { await unlink(temporary); }
}

export async function appendEvent(dir, project, prepare, { initialize = false } = {}) {
  const path = pathFor(dir);
  if (initialize) {
    await privateDirectory(resolve(dir));
    await privateDirectory(path);
  }
  for (let remaining = 4; remaining > 0; remaining--) {
    const { state, records, totalBytes } = await readJournal(dir, project, { missing: initialize });
    const event = await prepare(state);
    const projected = project(state, event);
    const sequence = countRevision(records.length + 1);
    const body = { sequence, previous: records.at(-1)?.hash ?? emptyHash, event, effects: projected.effects };
    const hash = digest(JSON.stringify(body));
    const bytes = JSON.stringify({ ...body, hash }) + '\n';
    requireCondition(Buffer.byteLength(bytes) <= MAX_RECORD_BYTES, 'Journal record exceeds its byte limit.');
    requireCondition(totalBytes + Buffer.byteLength(bytes) <= MAX_JOURNAL_BYTES, 'Journal byte limit reached. Use a new simulation workspace.');
    if (await publish(path, recordName(sequence), bytes)) return projected;
  }
  throw new Error('Workspace is busy. Run the command again.');
}

function countRevision(sequence) {
  requireCondition(sequence <= MAX_RECORDS, 'Journal revision limit reached. Use a new simulation workspace.');
  return sequence;
}

export async function storeArtifact(dir, manifest, bytes) {
  requireCondition(matchesArtifact(bytes, manifest), 'Artifact digest or size does not match its signed manifest.');
  const path = join(resolve(dir), 'artifacts');
  await checkDirectory(resolve(dir));
  await privateDirectory(path);
  if (!await publish(path, manifest.sha256 + '.bin', bytes)) {
    requireCondition(await checkArtifact(dir, manifest), 'Stored artifact is corrupt.');
    await syncDir(path);
  }
}

export async function checkArtifact(dir, manifest) {
  try {
    const bytes = await readBounded(join(resolve(dir), 'artifacts', manifest.sha256 + '.bin'), MAX_ARTIFACT_BYTES);
    return matchesArtifact(bytes, manifest);
  } catch { return false; }
}
