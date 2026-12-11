# Simulated device integration contract

Bootrill keeps a command and a device report distinct. This contract describes the data an adapter would map to and the transitions it must preserve. The repository includes a deterministic in-process adapter. Deploying a real adapter requires authenticated device identities, an authorized transport, and independent device and bootloader validation.

## Manifest and release

A document contains a `manifest` object and its Ed25519 `signature` in canonical base64. The signed payload is UTF-8 bytes of `bootrill-manifest-v1`, a NUL byte, and the compact JSON object with fields in this order.

| Field | Meaning |
| --- | --- |
| `schema` | Format version, currently the integer 1 |
| `hardware` | Exact hardware class shared by the intended devices |
| `version` | Firmware label shown to the operator |
| `sequence` | Positive integer up to JavaScript's maximum safe integer |
| `bytes` | Image size, from 1 to 8 MiB |
| `sha256` | Lowercase hexadecimal SHA-256 of the image |

A workspace trusts one Ed25519 public key. The operator provisions it at initialization. A release is stored by its verified digest and stays read-only through the CLI. The controller reserves a manifest sequence on dispatch. A device can retry the exact release at the reserved sequence. A different release requires a greater sequence even when the firmware version label is lower. A rollback returns to the prior bank while keeping the reservation. A real device would need to enforce these sequence and identity checks in tamper-resistant local state.

## Command

Each dispatch binds the device and rollout to a unique `correlation` value of the form `rollout:device:generation`. An adapter must use that value to identify repeat delivery of the same command and avoid reinstalling on redelivery.

| Field | Meaning |
| --- | --- |
| `mode` | `update` or `rollback` |
| `target` and `targetDigest` | Version label and image digest the controller requests |
| `fallback` and `fallbackDigest` | Image the device must keep available for recovery |
| `fallbackBank` | Bank reported immediately before the first dispatch. New rollouts pin rollback to that bank. |

An initially enrolled image has an operator-supplied version, an unknown digest represented by null, and simulated bank A. Registered images always have a digest. Journals created with the earlier prior-image policy retain that behavior during replay.

## Report

A report is scoped to the enrolled device and command. It includes `device`, `correlation`, positive monotonic `boot`, positive `sequence` within the boot, `version`, `sha256`, active `bank`, `phase`, downloaded `bytes`, and nullable `reason`. Initial enrollment appears as an observation at boot 1 and sequence 0. A reboot increments the boot counter and restarts the report sequence at one.

| Phase | Evidence |
| --- | --- |
| `downloading` | Partial transfer while the old bank is active |
| `download_verified` | Full length and digest verified |
| `staged` | Candidate image available in the inactive bank |
| `trial_boot` | A new boot from the candidate bank with the expected version and digest |
| `healthy` | A passing sample from the same trial boot and bank |
| `recovered` | A failed trial or interrupted install returned to the retained image |
| `integrity_failed` | The image failed digest or length verification while the retained bank stayed active |
| `rollback_confirmed` | The rollback target has been observed on the device |
| `recovery_unavailable` | The adapter could not find the retained image |

The controller drops a report with the wrong correlation or a non-increasing boot and sequence pair. For a trial to become healthy, it requires the configured number of consecutive passing samples from the same boot and bank. A sequence gap restarts the count. The operator's deadline uses the virtual tick at dispatch, so a delayed report cannot revive an expired attempt.

## Fault script format

Load an array with up to 16 entries. A fault is consumed when its phase is reached. The `times` field is a bounded positive count. For disconnection and power loss, `delay` can set the reconnection delay in virtual ticks. Omit it for the default of two ticks.

| Stage | Fault kinds |
| --- | --- |
| `download` | `disconnect`, `power_loss` |
| `install` | `power_loss` |
| `boot` | `failed_boot`, `power_loss` |
| `health` | `unhealthy`, `power_loss` |
| `report` | `duplicate`, `stale` |

Disconnection preserves the partial transfer. Power loss clears partial data and restarts on the retained bank. A failed or unhealthy trial reboots to the retained bank before reporting recovery. Duplicate and stale faults replay a message the simulator already emitted.
