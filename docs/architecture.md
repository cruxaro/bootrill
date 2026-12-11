# Architecture

Bootrill runs an operator and a fleet simulator in one local CLI. The rollout planner opens a sorted canary cohort, waits for every member to report the target version and the required consecutive healthy samples, and then opens successive bounded waves. An exhausted attempt suspends dispatch immediately. Retrying a suspended wave requires an operator decision. Pause stops new commands and retries while already dispatched attempts can still send reports.

The controller's requested version comes from a correlated command. The observed version comes from an accepted device observation. Each command carries a rollout ID, device ID and generation. The device uses a monotonic boot count and a report sequence within that boot. Rejecting obsolete generations and duplicate or decreasing report positions keeps stale evidence out of the current decision.

Virtual ticks make scenarios deterministic. Download interruption leaves a partial byte count. Simulated power loss discards download progress, reboots from the retained stable bank, and retries through the bounded controller policy. Failed boots and failed health checks recover the previous stable bank. The simulator retains that bank even after a healthy install for an explicit operator rollback. The result remains pending until a fresh report confirms the rollback target. The simulator models byte counts and state transitions, with real Ed25519 signature and SHA-256 artifact checks over local files.

The journal records every input and its derived effects as one numbered hash-linked record. Replay recomputes effects and builds the current projection. A writer fsyncs the temporary file and publishes an unused sequence name with a same-directory hard link. Contending writers reread and retry instead of overwriting a revision. The operator receives success after the directory sync. There is one workspace, one compatible hardware class per rollout, and one active rollout at a time.

Release registration serializes artifact writes in a fixed staging directory. It checks the projected release and journal capacity before staging a new image. Each new image reserves space within the 256 MiB artifact quota. Its staged and published names refer to one inode. The journal can publish a release only after the blob has been verified and synced. These operations can leave a staged inode after an interruption. Recovery drops its published link only if the verified journal contains no reference to the digest.

## Sources

- [RFC 9124](https://www.rfc-editor.org/rfc/rfc9124) describes authenticated digests, compatible device classes, and manifest sequence numbers independent of firmware versions. Bootrill uses a deliberately narrow versioned JSON format.
- [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032) specifies the Ed25519 signature primitive. Bootrill uses the platform implementation in Node.
- [Mender state scripts](https://docs.mender.io/artifact-creation/state-scripts) describe rollback and power-loss paths. Bootrill models a retained A/B bank and delayed health confirmation.
