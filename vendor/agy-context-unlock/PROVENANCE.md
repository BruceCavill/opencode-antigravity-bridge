# Provenance

`agy-patch.py` is based on `agy-context-unlock/agy-patch.py` from
<https://github.com/lili-luo/dsh-plugin-bundle> at commit
`0a90ec37c69430608084e33ebc2f891e328c9e89`, with local adaptations for `agy 1.5.32`
(`store.(*Store).AutoCompactWindow` Gate 2 on arm64/x86-64,
`config.applyCheckpointExperimentOverride` Gate 3B on arm64/x86-64, and arm64
1-hop `os.Getenv` detection in `store.AutoCompactOverride`).

- Copyright (c) 2026 lili-luo, MIT License (see `LICENSE` in this directory).
- SHA-256: `f98b9c9b05939d0a874e4c3579a32d742e450f96cc197a5360e3d4ff444aeefd`
  (the bridge refuses to run the file if its hash differs).
- Upstream claims end-to-end verification on agy 1.4.12 - 1.5.3. Local `1.5.32`
  adaptations were gate-verified (patch, idempotent re-check, and patched site
  disassembly) on official macOS arm64 and Linux x86-64 binaries. The bridge
  never edits the official agy install: `agy-bridge context unlock` patches a
  bridge-managed copy and re-checks every gate on that copy.
