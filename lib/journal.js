import { randomUUID } from 'node:crypto';
import { mkdir, open, link, readdir, rmdir, unlink, lstat } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { setTimeout as wait } from 'node:timers/promises';
import { isDeepStrictEqual } from 'node:util';
import { digest, fields, identifier, readBounded, requireCondition, MAX_ARTIFACT_BYTES, matchesArtifact, verifyManifest } from './manifest.js';

const MAX_RECORD_BYTES = 96 * 1024;
const MAX_RECORDS = 4096;
const MAX_JOURNAL_BYTES = 32 * 1024 * 1024;
export const MAX_ARTIFACT_STORE_BYTES = 256 * 1024 * 1024;
const releaseStage = '.release-pending';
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

export async function appendEvent(dir, project, prepare, { initialize = false, beforePublish } = {}) {
  const path = pathFor(dir);
  if (initialize) {
    await privateDirectory(resolve(dir));
    await privateDirectory(path);
  }
  for (let remaining = 4; remaining > 0; remaining--) {
    const { state, records, totalBytes } = await readJournal(dir, project, { missing: initialize });
    const sequence = countRevision(records.length + 1);
    const event = await prepare(state);
    const projected = project(state, event);
    const body = { sequence, previous: records.at(-1)?.hash ?? emptyHash, event, effects: projected.effects };
    const hash = digest(JSON.stringify(body));
    const bytes = JSON.stringify({ ...body, hash }) + '\n';
    requireCondition(Buffer.byteLength(bytes) <= MAX_RECORD_BYTES, 'Journal record exceeds its byte limit.');
    requireCondition(totalBytes + Buffer.byteLength(bytes) <= MAX_JOURNAL_BYTES, 'Journal byte limit reached. Use a new simulation workspace.');
    if (beforePublish) await beforePublish(projected.state);
    if (await publish(path, recordName(sequence), bytes)) return projected;
  }
  throw new Error('Workspace is busy. Run the command again.');
}

function countRevision(sequence) {
  requireCondition(sequence <= MAX_RECORDS, 'Journal revision limit reached. Use a new simulation workspace.');
  return sequence;
}

async function acquireStage(stage) {
  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      await mkdir(stage, { mode: 0o700 });
      return;
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      if (attempt < 4) await wait(30);
    }
  }
  throw new Error('Release registration is busy. Retry after the writer exits. For interrupted registration, see recover-release.');
}

async function fileInfo(path) {
  try { return await lstat(path); }
  catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
}

async function stageArtifact(dir, path, stage, manifest, bytes) {
  const target = join(path, manifest.sha256 + '.bin');
  if (await fileInfo(target)) {
    requireCondition(await checkArtifact(dir, manifest), 'Stored artifact is corrupt.');
    await syncDir(path);
    return;
  }

  let totalBytes = 0;
  for (const name of await readdir(path)) {
    if (name === releaseStage) continue;
    const entry = await lstat(join(path, name));
    requireCondition(entry.isFile(), 'Unexpected entry in artifact store.');
    totalBytes += entry.size;
    requireCondition(totalBytes + bytes.length <= MAX_ARTIFACT_STORE_BYTES,
      'Artifact store exceeds its 256 MiB limit. Use a new simulation workspace.');
  }

  const temporary = join(stage, 'image-' + manifest.sha256);
  const file = await open(temporary, 'wx', 0o600);
  try {
    await file.writeFile(bytes);
    await file.sync();
  } finally { await file.close(); }
  requireCondition(matchesArtifact(await readBounded(temporary, MAX_ARTIFACT_BYTES), manifest),
    'Staged artifact failed verification.');
  await syncDir(stage);
  await link(temporary, target);
  await syncDir(path);
}

async function discardStage(dir, project, path, stage, { registered = false } = {}) {
  await checkDirectory(stage);
  const names = await readdir(stage);
  requireCondition(names.length <= 1 && names.every(name => /^image-[a-f0-9]{64}$/.test(name)),
    'Unexpected files in the release staging directory. Inspect the workspace before recovery.');
  for (const name of names) {
    const sha256 = name.slice('image-'.length);
    const temporary = join(stage, name);
    const target = join(path, sha256 + '.bin');
    const [source, linked] = await Promise.all([lstat(temporary), fileInfo(target)]);
    requireCondition(source.isFile(), 'Expected a regular staged image file.');
    if (!registered && linked?.dev === source.dev && linked.ino === source.ino) {
      const { state } = await readJournal(dir, project);
      if (![...state.releases.values()].some(manifest => manifest.sha256 === sha256)) await unlink(target);
    }
    await unlink(temporary);
  }
  await rmdir(stage);
  await syncDir(path);
}

// The fixed staging directory reserves the only artifact write slot. A journal
// race can retry publication while retaining the same staged inode.
export async function registerRelease(dir, project, id, document, bytes) {
  identifier(id, 'Release ID');
  const path = join(resolve(dir), 'artifacts');
  const stage = join(path, releaseStage);
  await checkDirectory(resolve(dir));
  // Refuse an uninitialized or unreadable workspace before acquiring storage.
  const initial = await readJournal(dir, project);
  const manifest = verifyManifest(document, initial.state.trust);
  requireCondition(matchesArtifact(bytes, manifest), 'Artifact digest or size does not match its signed manifest.');
  await privateDirectory(path);
  await acquireStage(stage);
  let registered = false;
  try {
    // The stage name must survive a crash before any artifact can be linked.
    await syncDir(path);
    const { state } = await readJournal(dir, project);
    if (state.releases.has(id)) {
      requireCondition(isDeepStrictEqual(state.releases.get(id), manifest), 'Release ID belongs to a different manifest.');
      requireCondition(await checkArtifact(dir, manifest), 'Stored artifact is corrupt.');
      registered = true;
      return { state, effects: [] };
    }
    const result = await appendEvent(dir, project, () => ({ type: 'release', id, document }), {
      beforePublish: async () => stageArtifact(dir, path, stage, manifest, bytes),
    });
    registered = true;
    return result;
  } finally {
    await discardStage(dir, project, path, stage, { registered });
  }
}

export async function recoverRelease(dir, project) {
  const path = join(resolve(dir), 'artifacts');
  const stage = join(path, releaseStage);
  await readJournal(dir, project);
  try { await checkDirectory(path); }
  catch (error) {
    if (error.code === 'ENOENT') return false;
    throw error;
  }
  if (!await fileInfo(stage)) return false;
  await discardStage(dir, project, path, stage);
  return true;
}

export async function checkArtifact(dir, manifest) {
  try {
    const path = join(resolve(dir), 'artifacts');
    await checkDirectory(path);
    const bytes = await readBounded(join(path, manifest.sha256 + '.bin'), MAX_ARTIFACT_BYTES);
    return matchesArtifact(bytes, manifest);
  } catch { return false; }
}
