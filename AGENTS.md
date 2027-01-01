# Agent guide

- This tool checks local snapshot integrity against an independently trusted
  manifest. Never imply the manifest is authentic, the model is safe, or its
  tensors are valid merely because the listed checks passed.
- Keep metadata-only the default. The `--full` flag is explicit, potentially
  expensive, and must never be run on a user's real weights without approval.
- Use Linux descriptor-relative I/O, reject symlinks, hardlinks, special files,
  traversal, duplicate keys, excess sizes and unknown inventory. Do not add
  automatic downloads, network access, model imports, shell execution or
  credential lookup. Do not read model payloads in routine tests.
- Tests use tiny inert synthetic fixtures only. Run
  `python3 -m unittest discover -s tests -v`, inventory check and `git diff --check`.
  Keep CI read-only and secret scan redacted. No personal manifests, logs,
  checkpoint weights or private model experiment results may be committed.
