# Pipeline, architecture and maintenance guide

## Scope and architecture

Local Model Integrity is a Linux-only Python 3.11+ standard-library CLI in [model_integrity.py](model_integrity.py), for checking a real-file local sharded Safetensors snapshot against a **separately trusted** manifest. The tool has no model importer, tokenizer, GPU, network, download, shell execution or credential lookup. Read [README.md](README.md) and [AGENTS.md](AGENTS.md). Configuration reviewed 2027-01-01 at [96fc54c82304](https://github.com/tbols2721/local-model-integrity/tree/96fc54c8230463c17f138528c3b19149f096fcea).

Input boundary: an independently authenticated manifest v1 outside the snapshot identifies an exact revision and inventory, required index and file roles/sizes/SHA-256; an optional Git blob SHA-1 is a different concept from payload SHA-256. The sharded index's nonempty weight map must name precisely the declared files, reject duplicate JSON keys and safe-path violations. Metadata-only default checks metadata hashes, declared weight existence/size, optional generated canonical LFS pointer Git hash and index consistency. It counts weight hashes **not** checked. Full mode deliberately streams weight bytes to compare payload SHA-256; it does not parse tensors or execute them. A matching manifest is meaningful only if trust was established independently.

## CI and local tests

[Offline integrity checks](.github/workflows/check.yml) runs on main pushes, pull requests and manual dispatch. One `tests` job (Ubuntu 24.04, 10 min) checks out exact commit with SHA-pinned Action/no persisted credential, runs source inventory and syntax, redacted Gitleaks, and synthetic unit/CLI tests. Default read-only contents permission, no other job or publish/deploy trigger. No custom secret or provider key referenced; do not add or print credentials.

Linux, Python 3.11+ stdlib, Git and Bash are sufficient for local tests; no library install/network/model data. The scanner tool provisioning separately requires curl, tar, sha256sum and the public Gitleaks release.

```sh
python3 .github/ci/source-check.py
python3 -m unittest discover -s tests -v
python3 model_integrity.py --help
git diff --check
```

Tests construct tiny inert temporary fixtures (not real models or Safetensors). They cover metadata-vs-full verification distinctions, mismatched hashes, missing/extra files, duplicate keys, traversal, symlinks/hardlinks, FIFOs and bounds. The actual CLI is exercised against synthetic inputs. Never invoke this command with the owner's real manifest or model path in routine tests; even metadata reads with user data or `--full` require appropriate authorization.

## Security controls and limits

The source checker compares exact expected tracked text paths, rejects symlink/non-regular files, >128 KiB, NUL, selected credential signatures, invalid Python AST or shell syntax, and withholds credential values. An explicit allowlist entry for this documentation does not weaken any other rule. Gitleaks from `bash .github/ci/secret-scan.sh` downloads checksum-verified 8.30.1 over HTTPS, scans clean tracked archive with default rules/no inline or repository suppressions and redacts all findings; not complete Git-history or local untracked scan. No external dependency graph declared, no dedicated CodeQL, advisory or OS-package scan. No real model data, credentials, manifests, private paths, identifiers, checkpoint logs or results belong in Git.

Production design uses Linux directory descriptors, relative path constraints, real regular file checks, no symlink following/hardlinks or unrecognized files/directories, bounded schema/index/files and streaming hashes. Declared limits: manifest ≤2 MiB, index ≤16 MiB, at most 4,096 files and 200,000 index entries, metadata ≤64 MiB each, weights ≤1 TiB each; full hashing reads 1 MiB chunks. File identity/size/mtime/ctime are checked around reads; this is **not** an atomic snapshot or guarantees against a concurrent hostile writer. Use quiescent reviewed real files, protect against change between verification/load, and do not run against untrusted mounts or symlink-based model caches.

No result asserts that the manifest/identity/signature was authenticated, actual tensor shapes/offsets/dtypes valid, model behavior safe, or licensing met. Metadata-only mode can miss same-size weight modifications; complete byte-integrity requires explicit full hashing. No auto-download or credential use to fix a mismatch. Review [README.md](README.md) for exact supported manifest schema, LFS pointer limits and source references.

## Deployment, protected branch and rollback

Active main rules require up-to-date normal PR, resolved review threads, successful `tests` context and no bypass actors; default branch deletion/non-fast-forward and version-tag updates/deletion blocked. Required approval count zero, independent review remains policy. Merge only exact verified changes through PR; verify resulting main. The merge publishes source, not a package, release asset or system install. No signer or publisher job is configured; keep existing license notices and don't grant rights on behalf of another project.

Run against separately approved trusted snapshots only, with manifest outside root, appropriate maintenance window for full I/O. Exit 0 means declared mode passed, 1 means verification failed, 2 invalid command usage. Stop on any invalid or unexpected file and investigate source/provenance; never create a matching manifest from suspect bytes as a substitute for trust. Preserve existing snapshots rather than deleting corrupt/unknown files. Revert source with a reviewed PR and rerun synthetic tests; do not rewrite main, change tags or overwrite prior verified assets. A confirmed leaked credential requires rotation/revocation and separate history review. Record exact source/test evidence, not private data or unverified model claims.
