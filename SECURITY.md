# Security boundaries

Bootrill runs local synthetic workloads. It has no network listener or client, transport credentials, bootloader integration, or physical firmware access.

Provision the workspace with the trusted Ed25519 public key. Keep the private key outside the workspace and repository. Bootrill opens its generated private key with mode 0600, refuses to replace existing key files, and writes no private key data to the journal. The trust key is fixed for the lifetime of the workspace. A fresh workspace can use a different key.

Registration verifies the Ed25519 signature and matches the artifact's exact byte length and SHA-256. The simulator checks its stored image again before download verification, staging, and the trial boot. It retains the old image identity for recovery and keeps the reserved manifest sequence across rollback. The A/B behavior models candidate banks and confirmation. It establishes no secure boot or flash survival property for a physical device.

The CLI expects a trusted local workspace. It bounds its inputs and opens regular files without following a final symlink. The journal checks revisions, record hashes, and replayed effects. Protect the workspace with OS permissions. Anyone who can rewrite the entire journal and its trust root can replace its history. Preserve the last revision hash elsewhere if you need to compare the history with a previously observed head.

The target filesystem needs atomic same-directory hard links and directory fsync. Journal revisions are capped at 4,096 records and 32 MiB, with up to 48 devices, 48 rollouts and 64 releases per workspace. Images are capped at 8 MiB each. A process interrupted around publication can leave a hidden pending file. Its presence cannot advance the journal. A multi-step tick command commits one tick at a time, so inspect status after an interruption.

Report a vulnerability privately to the repository owner via GitHub's private vulnerability reporting when available. Share a minimal synthetic reproducer and exclude live keys, proprietary images, or production evidence.
