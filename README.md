# Local Model Integrity

Check the exact file inventory of a local sharded model snapshot against a
**separately trusted** manifest. This Linux-only, standard-library Python
tool is a model-independent extension of offline snapshot verification:
validate local metadata before loading a model, distinguish Git blob
identifiers from payload SHA-256, and check that the index names all expected
weight shards. No model, tokenizer, accelerator runtime or third-party
model code is imported or executed.

This source-only repository contains **no model weights, personal manifests,
training data, benchmark logs or model-specific remote code**.

## Run

Requires Linux and Python 3.11 or newer. No Python dependency installation
or network connection is required.

```sh
python3 model_integrity.py --root /absolute/path/to/snapshot --manifest /absolute/path/to/trusted-manifest.json
```

The default mode hashes only metadata. It checks declared shard file sizes,
presence and index agreement without opening or reading the weight payloads.
A same-size damaged weight shard may pass this mode. The JSON report explicitly
counts the weight hashes **not** checked.

When you deliberately want a complete byte-integrity check, add `--full`:

```sh
python3 model_integrity.py --root /absolute/path/to/snapshot --manifest /absolute/path/to/trusted-manifest.json --full
```

This mode streams the raw local files to compute SHA-256. It does not decode
or execute weights, but it can take a long time and use substantial I/O.
Run it during an appropriate maintenance window. Exit status 0 means the
declared scope passed; 1 means verification failed, and 2 means command-line
usage was invalid.

## Manifest v1

Prepare the manifest **outside** the snapshot directory from separately
authenticated, independently reviewed metadata. This tool does not create or
download a manifest, obtain credentials, or establish publisher identity.
If you only hash a suspect model and then create a matching manifest, you
have not established its provenance.

The JSON manifest has exactly these top-level fields:

| Field | Value |
| --- | --- |
| `schema` | Integer 1 |
| `revision` | Lowercase 40-hex Git commit identifier, supplied by the manifest creator |
| `index` | Relative JSON shard-index path, included as a metadata file |
| `files` | Object keyed by each snapshot's exact relative file path |

Every file record has `size` (nonnegative integer byte size), `sha256` (64
lowercase hex digits), and `role` (`metadata` or `weights`). The optional
`git_blob_sha1` is a 40-hex Git blob identifier. It is not a substitute for
SHA-256. In this initial version, weight records must end in lowercase
`.safetensors`, and a sharded index is required. Other weight file formats
are not supported.

For ordinary files, the Git identifier includes the Git blob header as well
as the bytes; it is checked if supplied. For LFS-backed weight files, this
tool can check the Git blob identifier of the canonical three-line Git LFS v1
pointer constructed from the declared SHA-256 and size. That check validates
the **declared pointer fields** in either mode, not the payload. Extended
pointer formats are not supported by this optional field. The full mode
still verifies the mandatory weight SHA-256 directly.

The shard index must contain a nonempty `weight_map` naming exactly the
declared weight files as a set; no extra/missing shard references are
accepted. Duplicate JSON keys are rejected. The code counts tensor index
entries but does not inspect tensor definitions, dtypes, offsets or contents,
and does not validate an index's claimed `metadata.total_size`.

For a complete worked synthetic manifest and actual CLI execution, run:

```sh
python3 -m unittest discover -s tests -v
```

Fixtures are ephemeral, tiny byte strings deliberately **not** real
safetensors or models. Tests cover the supported verification scope, bad
hashes, missing and extra files, duplicate keys, path traversal, symlinks,
hardlinks, FIFOs and bounds. No fixture is left in a checkout.

## Boundaries

- Paths are local; no URLs or parent traversal. Manifest-relative paths are
  constrained to short ASCII names and at most eight components. On Linux,
  directories are walked through open directory descriptors, without
  following symlinks. Only directories required by the manifest are entered.
  Unexpected files or directories, hardlinks and non-regular files fail.
  This means the verifier cannot operate directly on models represented by
  a symlink-based shared cache; use an independently reviewed real-file snapshot.
- Manifest size ≤ 2 MiB; index size ≤ 16 MiB; at most 4,096 files and 200,000
  tensor index entries. Metadata files ≤ 64 MiB each; weight files ≤ 1 TiB
  each. Full hashing streams data in 1 MiB chunks; memory use of decoded
  index data is larger than its encoded size but bounded by the index limit.
- The verifier checks opened file identity, size, modification and change
  times around reads. It is not an atomic filesystem snapshot: use a
  quiescent, trusted local filesystem, preferably protected from modification,
  and prevent changes between verification and loading. Do not use it to
  certify arbitrary pseudo-filesystems, concurrent hostile writers or
  untrusted mounts.
- It has no model download or execution path. Neither mode attests to
  software supply-chain provenance, signature authenticity, weight safety,
  model behavior, license compliance or safe loading. Confirm those separately.
  A checksum match is only meaningful to the extent that the manifest is
  trusted.

## Evidence and CI

The read-only GitHub workflow uses the exact checkout action revision, does
not persist credentials, verifies the source-only inventory and syntax,
scans the committed snapshot with checksum-pinned Gitleaks (redacted; no
repository allowlists), and runs standard-library tests. The limited local
signature checker complements, rather than replaces, the secret scanner.
There are no third-party Python dependencies to audit.

Specifications used:

- [Git loose object format](https://git-scm.com/docs/gitformat-loose).
- [Git LFS pointer specification](https://github.com/git-lfs/git-lfs/blob/main/docs/spec.md).
- [Hugging Face Transformers sharded checkpoint index](https://huggingface.co/docs/transformers/models).
- [Python OS descriptor-relative operations](https://docs.python.org/3/library/os.html).

This is independent first-party source, not affiliated with any model vendor.
No third-party model files or third-party model implementation code are
distributed. No new general redistribution license for this repository source
is asserted here.
