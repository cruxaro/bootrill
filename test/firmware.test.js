import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { execFile } from 'node:child_process';
import { link, mkdir, mkdtemp, readdir, readFile, rm, symlink, truncate, writeFile } from 'node:fs/promises';
import { promisify } from 'node:util';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { appendEvent, checkArtifact, MAX_ARTIFACT_STORE_BYTES, readJournal, recoverRelease, registerRelease } from '../lib/journal.js';
import { matchesArtifact, readBounded, signManifest, verifyManifest } from '../lib/manifest.js';
import { project, status } from '../lib/controller.js';

const keys = () => generateKeyPairSync('ed25519', {
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
});
const bytes = Buffer.from('fixture-image-2.0.0');
const signing = keys();
const document = signManifest(signing.privateKey, bytes, 'board-v1', '2.0.0', 2);
const start = (overrides = {}) => ({ type: 'start', id: 'rollout-1', release: 'stable', devices: null, pinFallbackBank: true,
  canary: 1, waveSize: 2, maxAttempts: 2, retryDelay: 2, healthSamples: 2, timeout: 18, ...overrides });

function fixture() {
  let state = null;
  const effects = [];
  function put(event) {
    const result = project(state, event);
    state = result.state;
    effects.push(...result.effects);
    return result.effects;
  }
  function advance(ticks, artifactValid = true) {
    for (let i = 0; i < ticks; i++) put({ type: 'tick', artifactValid });
  }
  put({ type: 'init', publicKey: signing.publicKey });
  for (const device of ['rill-04', 'rill-01', 'rill-03', 'rill-02']) {
    put({ type: 'enroll', device, hardware: 'board-v1', version: '1.0.0' });
  }
  put({ type: 'release', id: 'stable', document });
  return { put, advance, effects, status: () => status(state) };
}

test('only admits exact signed image metadata and bytes', () => {
  const manifest = verifyManifest(document, signing.publicKey);
  assert.equal(matchesArtifact(bytes, manifest), true);
  assert.equal(matchesArtifact(Buffer.alloc(bytes.length), manifest), false);
  assert.equal(matchesArtifact(bytes.subarray(0, -1), manifest), false);
  assert.throws(() => verifyManifest(document, keys().publicKey), /signature verification/);
  assert.throws(() => verifyManifest({ ...document, manifest: { ...manifest, version: '2.0.1' } }, signing.publicKey), /signature verification/);
  assert.throws(() => verifyManifest({ ...document, manifest: { ...manifest, extras: true } }, signing.publicKey), /exactly these fields/);
});

test('wave openings follow fresh health from every member of the previous wave', () => {
  const fleet = fixture();
  fleet.put(start());
  const initial = fleet.status();
  assert.deepEqual(initial.devices.map(row => row.requested), ['2.0.0', null, null, null]);
  assert.deepEqual(initial.devices.map(row => row.reported), Array(4).fill('1.0.0'));
  fleet.advance(28);
  assert.equal(fleet.status().rollout.status, 'completed');
  assert.deepEqual(fleet.status().devices.map(row => row.reported), Array(4).fill('2.0.0'));
  const reports = new Map();
  const members = [['rill-01'], ['rill-02', 'rill-03'], ['rill-04']];
  let lastOpened = 0;
  for (const effect of fleet.effects) {
    if (effect.type === 'command_dispatched') reports.set(effect.device, { key: effect.correlation, healthy: 0 });
    if (effect.type === 'report_accepted' && effect.phase === 'healthy') {
      const row = reports.get(effect.device);
      assert.equal(effect.correlation, row.key);
      assert.equal(effect.version, '2.0.0');
      row.healthy++;
    }
    if (effect.type === 'wave_opened') {
      assert.equal(effect.wave, lastOpened + 1);
      if (lastOpened > 0) for (const device of members[lastOpened - 1]) assert.equal(reports.get(device).healthy, 2);
      lastOpened++;
    }
  }
  assert.equal(lastOpened, 3);
});

test('exhausted canary attempts suspend rollout, and resume cannot bypass canary', () => {
  const fleet = fixture();
  fleet.put({ type: 'faults', device: 'rill-01', faults: [{ stage: 'boot', kind: 'failed_boot', times: 2 }] });
  fleet.put(start());
  fleet.advance(18);
  let report = fleet.status();
  assert.equal(report.rollout.status, 'suspended');
  assert.equal(report.devices[0].state, 'failed');
  assert.equal(report.devices[0].reported, '1.0.0');
  assert.equal(report.devices[0].attempt, 2);
  assert.ok(fleet.effects.some(effect => effect.type === 'rollout_suspended' && effect.canary));
  assert.deepEqual(report.devices.slice(1).map(row => row.requested), [null, null, null]);
  fleet.put({ type: 'resume' });
  fleet.advance(3);
  assert.equal(fleet.status().rollout.wave, 1);
  fleet.advance(24);
  report = fleet.status();
  assert.equal(report.rollout.status, 'completed');
});

test('paused rollout still accepts device reports and holds the next wave', () => {
  const fleet = fixture();
  fleet.put(start());
  fleet.put({ type: 'pause' });
  fleet.advance(10);
  assert.equal(fleet.status().devices[0].state, 'healthy');
  assert.equal(fleet.status().rollout.wave, 1);
  assert.equal(fleet.status().devices[1].requested, null);
  fleet.put({ type: 'resume' });
  assert.equal(fleet.status().rollout.wave, 2);
  assert.equal(fleet.status().devices[1].reported, '1.0.0');
});

test('disconnect preserves partial download and power loss returns to the retained bank', () => {
  const fleet = fixture();
  fleet.put(start());
  fleet.advance(1);
  const retained = fleet.status().devices[0].progress.downloaded;
  assert.ok(retained > 0);
  fleet.put({ type: 'faults', device: 'rill-01', faults: [
    { stage: 'download', kind: 'disconnect', times: 1, delay: 3 },
    { stage: 'install', kind: 'power_loss', times: 1 },
    { stage: 'report', kind: 'duplicate', times: 1 },
    { stage: 'report', kind: 'stale', times: 1 },
  ] });
  fleet.advance(31);
  assert.equal(fleet.effects.find(effect => effect.type === 'disconnect').retainedBytes, retained);
  assert.equal(fleet.effects.find(effect => effect.type === 'power_loss').retainedBytes, 0);
  assert.equal(fleet.effects.filter(effect => effect.type === 'device_reconnected').length, 2);
  assert.equal(fleet.effects.filter(effect => effect.type === 'report_ignored' && effect.reason === 'stale_or_duplicate').length, 2);
  assert.ok(fleet.effects.some(effect => effect.type === 'report_accepted' && effect.phase === 'recovered' && effect.bank === 'A'));
  assert.equal(fleet.status().rollout.status, 'completed');
  assert.equal(fleet.status().devices[0].attempt, 2);
});

test('a trial that reports the new version can still fail health and recover without opening the next wave', () => {
  const fleet = fixture();
  fleet.put({ type: 'faults', device: 'rill-01', faults: [{ stage: 'health', kind: 'unhealthy', times: 1 }] });
  fleet.put(start({ maxAttempts: 1 }));
  fleet.advance(5);
  assert.equal(fleet.status().devices[0].reported, '2.0.0');
  assert.equal(fleet.status().devices[0].state, 'running');
  fleet.advance(1);
  assert.equal(fleet.status().devices[0].reported, '1.0.0');
  assert.equal(fleet.status().rollout.status, 'suspended');
  assert.equal(fleet.status().rollout.wave, 1);
});

test('rollback target and observed bank remain separate until acknowledged', () => {
  const fleet = fixture();
  fleet.put(start());
  fleet.advance(28);
  fleet.put({ type: 'rollback' });
  const pending = fleet.status();
  assert.equal(pending.rollout.status, 'rolling_back');
  assert.ok(pending.devices.every(device => device.requested === '1.0.0' && device.reported === '2.0.0'));
  fleet.advance(1, false);
  const done = fleet.status();
  assert.equal(done.rollout.status, 'rolled_back');
  assert.ok(done.devices.every(device => device.reported === '1.0.0' && device.reportedBank === 'A' && device.state === 'rolled_back'));
  const old = signManifest(signing.privateKey, Buffer.from('old release'), 'board-v1', '0.9.0', 1);
  fleet.put({ type: 'release', id: 'old', document: old });
  assert.throws(() => fleet.put(start({ id: 'obsolete', release: 'old' })), /obsolete/);
});

test('unavailable images fail integrity and do not enter the trial bank', () => {
  const fleet = fixture();
  fleet.put(start());
  fleet.advance(4);
  fleet.advance(1, false);
  assert.equal(fleet.status().devices[0].reported, '1.0.0');
  assert.equal(fleet.status().devices[0].reason, 'artifact_check_failed');
  assert.equal(fleet.status().rollout.status, 'suspended');
});

test('an offline rollback times out without confirmation and can be reissued', () => {
  const fleet = fixture();
  fleet.put({ type: 'faults', device: 'rill-01', faults: [{ stage: 'download', kind: 'disconnect', times: 1, delay: 12 }] });
  fleet.put(start({ timeout: 8 }));
  fleet.advance(1);
  fleet.put({ type: 'rollback' });
  fleet.advance(9);
  assert.equal(fleet.status().rollout.status, 'rollback_failed');
  assert.equal(fleet.status().devices[0].reason, 'timeout');
  assert.equal(fleet.status().devices[0].observedAt, 0);
  fleet.put({ type: 'rollback' });
  fleet.advance(3);
  assert.equal(fleet.status().rollout.status, 'rolled_back');
  assert.equal(fleet.status().devices[0].observedAt, 13);
  assert.ok(fleet.status().devices.slice(1).every(device => device.state === 'cancelled'));
});

test('rollback restores the prior image even when two releases share a version label', () => {
  const fleet = fixture();
  fleet.put(start({ devices: ['rill-01'] }));
  fleet.advance(10);
  const later = signManifest(signing.privateKey, Buffer.from('new bytes with existing version'), 'board-v1', '2.0.0', 3);
  fleet.put({ type: 'release', id: 'later', document: later });
  fleet.put(start({ id: 'rollout-2', release: 'later', devices: ['rill-01'] }));
  fleet.advance(10);
  assert.equal(fleet.status().devices[0].reportedDigest, later.manifest.sha256);
  fleet.put({ type: 'rollback' });
  assert.equal(fleet.status().devices[0].requestedDigest, document.manifest.sha256);
  assert.equal(fleet.status().devices[0].reportedDigest, later.manifest.sha256);
  fleet.advance(1);
  assert.equal(fleet.status().devices[0].reportedDigest, document.manifest.sha256);
  assert.equal(fleet.status().rollout.status, 'rolled_back');
});

test('rollback restores the recorded physical bank when both banks contain the exact same image', () => {
  const fleet = fixture();
  fleet.put(start({ devices: ['rill-01'] }));
  fleet.advance(10);
  assert.equal(fleet.status().devices[0].reportedBank, 'B');
  fleet.put(start({ id: 'same-release-again', devices: ['rill-01'] }));
  fleet.advance(10);
  assert.equal(fleet.status().devices[0].reportedBank, 'A');
  fleet.put({ type: 'rollback' });
  fleet.advance(1);
  assert.equal(fleet.status().devices[0].reportedBank, 'B');
  assert.equal(fleet.status().rollout.status, 'rolled_back');
});

test('journal publishes competing revisions without overwriting and detects altered records', async t => {
  const workspace = await mkdtemp(join(tmpdir(), 'bootrill-journal-'));
  t.after(() => rm(workspace, { recursive: true, force: true }));
  const put = (event, initialize = false) => appendEvent(workspace, project, () => event, { initialize });
  await put({ type: 'init', publicKey: signing.publicKey }, true);
  await Promise.all(['node-a', 'node-b', 'node-c'].map(device => put({ type: 'enroll', device, hardware: 'board-v1', version: '1.0.0' })));
  const { state, records } = await readJournal(workspace, project);
  assert.equal(state.devices.size, 3);
  assert.equal(records.length, 4);
  assert.deepEqual([...state.devices.keys()].sort(), ['node-a', 'node-b', 'node-c']);
  const record = join(workspace, 'journal', '00000002.json');
  await writeFile(record, String(await readFile(record)).replace('board-v1', 'board-v2'));
  await assert.rejects(readJournal(workspace, project), /hash check failed at revision 2/);
});

test('artifact storage detects corruption, large inputs and symlinks', async t => {
  const workspace = await mkdtemp(join(tmpdir(), 'bootrill-artifact-'));
  t.after(() => rm(workspace, { recursive: true, force: true }));
  await appendEvent(workspace, project, () => ({ type: 'init', publicKey: signing.publicKey }), { initialize: true });
  await registerRelease(workspace, project, 'stable', document, bytes);
  assert.equal(await checkArtifact(workspace, document.manifest), true);
  await registerRelease(workspace, project, 'stable', document, bytes);
  assert.equal((await readJournal(workspace, project)).records.length, 2);
  const file = join(workspace, 'artifacts', document.manifest.sha256 + '.bin');
  const alias = join(workspace, 'alias');
  await symlink(file, alias);
  await assert.rejects(readBounded(alias, 400), error => error.code === 'ELOOP');
  await assert.rejects(readBounded(file, 1), /byte limit/);
  await writeFile(file, Buffer.alloc(bytes.length));
  assert.equal(await checkArtifact(workspace, document.manifest), false);
});

async function releaseWorkspace(t) {
  const workspace = await mkdtemp(join(tmpdir(), 'bootrill-release-'));
  t.after(() => rm(workspace, { recursive: true, force: true }));
  await appendEvent(workspace, project, () => ({ type: 'init', publicKey: signing.publicKey }), { initialize: true });
  return workspace;
}

test('rejected release IDs, conflicting retries, and release-count limits consume no image storage', async t => {
  const workspace = await releaseWorkspace(t);
  await registerRelease(workspace, project, 'stable', document, bytes);
  for (let i = 0; i < 63; i++) {
    await appendEvent(workspace, project, () => ({ type: 'release', id: 'prior-' + i, document }));
  }
  for (let i = 0; i < 3; i++) {
    const rejected = Buffer.from('rejected image ' + i);
    const doc = signManifest(signing.privateKey, rejected, 'board-v1', '2.0.2', 3 + i);
    await assert.rejects(registerRelease(workspace, project, '../bad-' + i, doc, rejected), /Release ID must contain/);
    await assert.rejects(registerRelease(workspace, project, 'stable', doc, rejected), /different manifest/);
    await assert.rejects(registerRelease(workspace, project, 'excess-' + i, doc, rejected), /release limit/);
  }
  assert.deepEqual(await readdir(join(workspace, 'artifacts')), [document.manifest.sha256 + '.bin']);
});

test('journal size validation rejects a release before staging image bytes', async t => {
  const workspace = await releaseWorkspace(t);
  const largeRecord = (state, event) => {
    const result = project(state, event);
    if (event?.type === 'release') result.effects.push({ payload: 'x'.repeat(96 * 1024) });
    return result;
  };
  await assert.rejects(registerRelease(workspace, largeRecord, 'stable', document, bytes), /record exceeds its byte limit/);
  assert.deepEqual(await readdir(join(workspace, 'artifacts')), []);
  assert.equal((await readJournal(workspace, project)).records.length, 1);
});

test('competing releases account for all image bytes before writing and can reuse a stored digest', async t => {
  const workspace = await releaseWorkspace(t);
  const artifacts = join(workspace, 'artifacts');
  await mkdir(artifacts);
  // The quota uses logical bytes, so a sparse filler exercises the real bound cheaply.
  const filler = join(artifacts, 'f'.repeat(64) + '.bin');
  await writeFile(filler, '');
  await truncate(filler, MAX_ARTIFACT_STORE_BYTES - bytes.length);
  const alternative = Buffer.alloc(bytes.length, 65);
  const later = signManifest(signing.privateKey, alternative, 'board-v1', '2.0.1', 3);
  const options = [['a', document, bytes], ['b', later, alternative]];
  const results = await Promise.allSettled(options.map(args => registerRelease(workspace, project, ...args)));
  assert.deepEqual(results.map(result => result.status).sort(), ['fulfilled', 'rejected']);
  const rejected = results.findIndex(result => result.status === 'rejected');
  const failure = results[rejected].reason.message;
  if (/registration is busy/.test(failure)) {
    await assert.rejects(registerRelease(workspace, project, ...options[rejected]), /256 MiB limit/);
  } else {
    assert.match(failure, /256 MiB limit/);
  }
  const winner = options[results.findIndex(result => result.status === 'fulfilled')];
  await registerRelease(workspace, project, ...winner);
  await registerRelease(workspace, project, 'reuse', ...winner.slice(1));
  const { state } = await readJournal(workspace, project);
  assert.equal(state.releases.size, 2);
  assert.equal((await readdir(artifacts)).length, 2);
});

test('recovering a staged release drops only its own unreferenced link', async t => {
  const workspace = await releaseWorkspace(t);
  const artifacts = join(workspace, 'artifacts');
  const stage = join(artifacts, '.release-pending');
  const stored = join(artifacts, document.manifest.sha256 + '.bin');
  const staged = join(stage, 'image-' + document.manifest.sha256);
  await mkdir(stage, { recursive: true });
  await writeFile(staged, bytes);
  await link(staged, stored);
  await assert.rejects(registerRelease(workspace, project, 'stable', document, bytes), /registration is busy/);
  assert.equal(await recoverRelease(workspace, project), true);
  assert.deepEqual(await readdir(artifacts), []);
  await registerRelease(workspace, project, 'stable', document, bytes);
  await mkdir(stage);
  await link(stored, staged);
  assert.equal(await recoverRelease(workspace, project), true);
  assert.equal(await checkArtifact(workspace, document.manifest), true);
  assert.equal(await recoverRelease(workspace, project), false);
});

test('release recovery rejects a symlinked artifact directory and preserves its target', async t => {
  const workspace = await releaseWorkspace(t);
  assert.equal(await recoverRelease(workspace, project), false);
  const external = await mkdtemp(join(tmpdir(), 'bootrill-recovery-target-'));
  t.after(() => rm(external, { recursive: true, force: true }));
  const stage = join(external, '.release-pending');
  const file = join(stage, 'image-' + document.manifest.sha256);
  const linked = join(external, document.manifest.sha256 + '.bin');
  await mkdir(stage);
  await writeFile(file, bytes);
  await link(file, linked);
  await symlink(external, join(workspace, 'artifacts'));
  await assert.rejects(recoverRelease(workspace, project), /real directories/);
  assert.deepEqual(await readFile(file), bytes);
  assert.deepEqual(await readFile(linked), bytes);
});

test('CLI resumes the durable canary demo across processes', async t => {
  const workspace = await mkdtemp(join(tmpdir(), 'bootrill-cli-'));
  t.after(() => rm(workspace, { recursive: true, force: true }));
  const path = fileURLToPath(new URL('../bin/bootrill.js', import.meta.url));
  const exec = promisify(execFile);
  const bootrill = async (...args) => JSON.parse((await exec(process.execPath, [path, ...args, '--workspace', workspace, '--json'])).stdout);
  const started = await bootrill('demo', 'canary');
  assert.equal(started.rollout.status, 'active');
  await bootrill('tick', '--steps', '16');
  const checked = await bootrill('status');
  assert.equal(checked.rollout.status, 'suspended');
  assert.equal(checked.devices[1].requested, null);
  const history = await bootrill('history', '--limit', '40');
  assert.ok(history.some(record => record.effects.some(effect => effect.type === 'rollout_suspended')));
  await assert.rejects(bootrill('demo', 'canary'), /already initialized/);
});
