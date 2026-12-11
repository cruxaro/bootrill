import { count, fields, requireCondition } from './manifest.js';

const faultStages = {
  download: ['disconnect', 'power_loss'],
  install: ['power_loss'],
  boot: ['failed_boot', 'power_loss'],
  health: ['unhealthy', 'power_loss'],
  report: ['duplicate', 'stale'],
};

export function parseFaults(value) {
  requireCondition(Array.isArray(value) && value.length <= 16, 'A fault script can contain up to 16 entries.');
  return value.map(fault => {
    const { stage, kind, times, delay } = fault ?? {};
    fields(fault, delay === undefined ? ['stage', 'kind', 'times'] : ['stage', 'kind', 'times', 'delay'], 'Fault entry');
    requireCondition(Object.hasOwn(faultStages, stage) && faultStages[stage].includes(kind), 'Unsupported fault stage and kind.');
    const remaining = count(times, 1, 12, 'Fault repetitions');
    const outage = delay === undefined ? 2 : count(delay, 1, 12, 'Fault outage');
    if (delay !== undefined) requireCondition(kind === 'disconnect' || kind === 'power_loss', 'Only connectivity faults have an outage.');
    return { stage, kind, remaining, delay: outage };
  });
}

export function newSimulator(initialVersion) {
  return {
    boot: 1, sequence: 0, active: 'A', banks: { A: { version: initialVersion, sha256: null }, B: null },
    offlineUntil: 0, job: null, previousReport: null,
  };
}

function takeFault(device, stage) {
  const fault = device.faults.find(entry => entry.stage === stage && entry.remaining > 0);
  if (fault) fault.remaining--;
  return fault;
}

function reboot(sim, bank) {
  sim.boot++;
  sim.sequence = 0;
  sim.active = bank;
}

function fallbackBank(sim, command) {
  const banks = command.fallbackBank ? [command.fallbackBank] : Object.keys(sim.banks);
  return banks.find(bank => sim.banks[bank]?.version === command.fallback &&
    sim.banks[bank]?.sha256 === command.fallbackDigest);
}

function startJob(sim, command) {
  const fallback = fallbackBank(sim, command);
  // Superseding a trial returns the simulated device to the retained bank.
  if (command.mode === 'update' && fallback && sim.active !== fallback) reboot(sim, fallback);
  sim.job = {
    correlation: command.correlation, phase: command.mode === 'rollback' ? 'rollback' : 'download',
    bytes: 0, fallback, inactive: fallback === 'A' ? 'B' : 'A',
  };
}

export function simulate(device, clock, command, manifest, integrity, effect) {
  const sim = device.sim;
  if (clock < sim.offlineUntil) return [];
  if (sim.offlineUntil) {
    effect('device_reconnected', { device: device.id });
    sim.offlineUntil = 0;
  }
  if (!sim.job || sim.job.correlation !== command.correlation) startJob(sim, command);
  const job = sim.job;

  if (!job.fallback) return send('recovery_unavailable', 'retained_bank_missing');
  if (job.phase === 'lost_power') return send('recovered', 'power_loss');
  if (job.phase === 'rollback') {
    if (sim.active !== job.fallback) reboot(sim, job.fallback);
    return send('rollback_confirmed');
  }

  const fault = takeFault(device, job.phase);
  if (fault?.kind === 'disconnect' || fault?.kind === 'power_loss') {
    sim.offlineUntil = clock + fault.delay;
    if (fault.kind === 'power_loss') {
      reboot(sim, job.fallback);
      job.phase = 'lost_power';
      job.bytes = 0;
    }
    effect(fault.kind, { device: device.id, phase: fault.stage, retainedBytes: job.bytes, reconnectAt: sim.offlineUntil });
    return [];
  }
  if (fault?.kind === 'failed_boot' || fault?.kind === 'unhealthy') {
    reboot(sim, job.fallback);
    return send('recovered', fault.kind);
  }

  switch (job.phase) {
    case 'download':
      job.bytes = Math.min(manifest.bytes, job.bytes + Math.max(1, Math.ceil(manifest.bytes / 3)));
      if (job.bytes < manifest.bytes) return send('downloading');
      if (!integrity) return send('integrity_failed', 'artifact_check_failed');
      job.phase = 'install';
      return send('download_verified');
    case 'install':
      if (!integrity) return send('integrity_failed', 'artifact_check_failed');
      sim.banks[job.inactive] = { version: manifest.version, sha256: manifest.sha256 };
      job.phase = 'boot';
      return send('staged');
    case 'boot':
      if (!integrity) return send('integrity_failed', 'artifact_check_failed');
      reboot(sim, job.inactive);
      job.phase = 'health';
      return send('trial_boot');
    case 'health':
      return send('healthy');
    default:
      throw new Error('Invalid simulated phase.');
  }

  function send(phase, reason = null) {
    const report = {
      device: device.id, correlation: command.correlation, boot: sim.boot, sequence: ++sim.sequence,
      ...sim.banks[sim.active], bank: sim.active, phase, bytes: job.bytes, reason,
    };
    const old = sim.previousReport;
    sim.previousReport = report;
    // A stale-report script waits until there is an earlier report to replay.
    if (!old && device.faults.find(entry => entry.stage === 'report' && entry.remaining > 0)?.kind === 'stale') return [report];
    const reportFault = takeFault(device, 'report');
    if (reportFault?.kind === 'duplicate') return [report, report];
    if (reportFault?.kind === 'stale') return [report, old];
    return [report];
  }
}
