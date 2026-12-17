import assert from "node:assert/strict"
import { spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { test } from "node:test"
import { ContextError, PATCHER, REQUIRED_GATES, contextStatus, disableContext, parseGates, selectAgy, sha256File, unlockContext } from "./context-unlock.mjs"
import { main } from "./bin/agy-bridge.mjs"
import { declaredContextWindow } from "./context-policy.mjs"

// A fake "agy" file plus an injected runner: no real agy, python or model runs.
const tmp = prefix => fs.mkdtempSync(path.join(os.tmpdir(), prefix))
function setup(content = "OFFICIAL-AGY-v1") {
  const home = tmp("ctx-")
  const agy = path.join(home, "agy")
  fs.writeFileSync(agy, content, { mode: 0o755 })
  const env = { AGY_BRIDGE_CONTEXT_DIR: path.join(home, "state"), PATH: home }
  return { home, agy, env }
}
const gateLines = (mark, text) => REQUIRED_GATES.map(g => `[${mark}] [Gate ${g}] fake: ${text}`).join("\n")
// Behaves like the pinned script: dry-run reports gates; --in-place rewrites.
function fakeRun({ version = "1.5.4", skipGate, officialChanged, failApply } = {}) {
  const calls = []
  const run = (file, args) => {
    calls.push([path.basename(file), ...args.map(a => (a.startsWith("/") ? path.basename(a) : a))])
    if (args[0] === "-c") return { code: 0, stdout: "", stderr: "" }
    if (args.includes("--version")) return { code: 0, stdout: version + "\n", stderr: "" }
    const binary = args[args.indexOf("--binary") + 1]
    const patched = fs.readFileSync(binary, "utf8").endsWith("+PATCHED")
    if (args.includes("--in-place")) {
      if (failApply) return { code: 1, stdout: "", stderr: "error: cannot overwrite" }
      fs.appendFileSync(binary, "+PATCHED")
      return { code: 0, stdout: "", stderr: "" }
    }
    const lines = (patched ? gateLines("=", "already patched") : gateLines("*", "will patch")).split("\n")
      .filter(line => !(skipGate && line.includes(`Gate ${skipGate}]`)))
    return { code: 0, stdout: lines.join("\n"), stderr: "" }
  }
  return { run, calls }
}

test("client context declarations require managed unlock above 512K and honor smaller model windows", () => {
  const cases = [
    [{}, 512_000],
    [{ physical: 1_048_576 }, 512_000],
    [{ requested: "512000" }, 512_000],
    [{ requested: "900000", physical: 1_048_576 }, 512_000],
    [{ requested: "300000", physical: 250_000 }, 250_000],
    [{ physical: 65_536 }, 65_536],
    [{ unlocked: true }, 1_048_576],
    [{ unlocked: true, physical: 1_000_000 }, 1_000_000],
    [{ unlocked: true, requested: "900000", physical: 1_048_576 }, 900_000],
    [{ unlocked: true, requested: "900000", physical: 250_000 }, 250_000],
    [{ unlocked: true, requested: "512000" }, 512_000],
    [{ unlocked: true, model: "gpt-oss-120b-medium", requested: "900000" }, 131_072],
    [{ model: "gpt-oss-120b", physical: 65_536 }, 65_536],
  ]
  for (const [options, expected] of cases) assert.equal(declaredContextWindow(options), expected, JSON.stringify(options))
  for (const requested of ["", "bad", "0", "-1", "512000.5", "1048577", "Infinity"]) {
    assert.equal(declaredContextWindow({ requested }), 512_000, requested)
    assert.equal(declaredContextWindow({ requested, unlocked: true }), 1_048_576, requested)
  }
})

test("the bundled patcher matches its pinned SHA-256, provenance and MIT license", () => {
  assert.equal(sha256File(PATCHER.path), PATCHER.sha256)
  assert.equal(PATCHER.commit, "0a90ec37c69430608084e33ebc2f891e328c9e89")
  const dir = path.dirname(PATCHER.path)
  assert.match(fs.readFileSync(path.join(dir, "LICENSE"), "utf8"), /MIT License[\s\S]*Copyright \(c\) 2026 lili-luo/)
  const provenance = fs.readFileSync(path.join(dir, "PROVENANCE.md"), "utf8")
  assert.match(provenance, new RegExp(PATCHER.commit))
  assert.match(provenance, new RegExp(PATCHER.sha256))
})

test("default is off and nothing is selected without an unlock", () => {
  const { agy, env } = setup()
  const status = contextStatus({ env, official: agy })
  assert.equal(status.state, "default")
  assert.equal(status.active, false)
  assert.deepEqual(selectAgy(agy, env), { path: agy, unlocked: false })
})

test("unlock patches only a managed copy, records hashes, and leaves the official agy untouched", () => {
  const { agy, env } = setup()
  const officialSha = sha256File(agy)
  const { run, calls } = fakeRun()
  const status = unlockContext({ env, agyPath: agy, run })
  assert.equal(sha256File(agy), officialSha, "official install unchanged")
  assert.equal(status.state, "unlocked")
  assert.ok(status.active)
  const manifest = JSON.parse(fs.readFileSync(path.join(env.AGY_BRIDGE_CONTEXT_DIR, "manifest.json"), "utf8"))
  assert.equal(manifest.enabled, true)
  assert.equal(manifest.source.sha256, officialSha)
  assert.equal(manifest.patcher.sha256, PATCHER.sha256)
  assert.equal(manifest.patched.sha256, sha256File(path.join(env.AGY_BRIDGE_CONTEXT_DIR, manifest.patched.file)))
  assert.notEqual(manifest.patched.sha256, officialSha)
  assert.equal(manifest.agyVersion, "1.5.4")
  assert.deepEqual(manifest.gates, REQUIRED_GATES)
  assert.ok(calls.every(call => !call.includes(agy)), "the official path is never given to the patcher")
  assert.ok(calls.some(call => call.includes("--in-place") && call.includes("--no-backup")))
  assert.ok(calls.filter(call => call.includes("--dry-run")).length >= 2, "gates checked before and after")
  assert.deepEqual(selectAgy(agy, env), { path: status.path, unlocked: true })
  assert.deepEqual(fs.readdirSync(env.AGY_BRIDGE_CONTEXT_DIR).filter(n => n.startsWith(".")), [])
})

test("unsupported builds fail closed and keep the default", () => {
  for (const options of [{ skipGate: "4B" }, { failApply: true }]) {
    const { agy, env } = setup()
    assert.throws(() => unlockContext({ env, agyPath: agy, run: fakeRun(options).run }), ContextError)
    assert.equal(contextStatus({ env, official: agy }).state, "default")
    assert.deepEqual(selectAgy(agy, env), { path: agy, unlocked: false })
    assert.equal(fs.readFileSync(agy, "utf8"), "OFFICIAL-AGY-v1")
    assert.deepEqual(fs.readdirSync(env.AGY_BRIDGE_CONTEXT_DIR).filter(n => n !== "manifest.json"), [], "staging discarded")
  }
  // An already-modified (not official) binary is refused rather than adopted.
  const { agy, env } = setup("ALREADY+PATCHED+PATCHED")
  const { run } = fakeRun()
  const already = (file, args) => args.includes("--dry-run") ? { code: 0, stdout: gateLines("=", "already patched"), stderr: "" } : run(file, args)
  assert.throws(() => unlockContext({ env, agyPath: agy, run: already }), /not an official build/)
  // A wrapper script or missing install is refused too.
  assert.throws(() => unlockContext({ env, agyPath: path.join(os.tmpdir(), "no-such-agy"), run }), ContextError)
})

test("a UI deadline bounds every command and an expired deadline starts no command", () => {
  const { agy, env } = setup()
  const fake = fakeRun()
  const run = (file, args, options) => {
    assert(options.timeout > 0 && options.timeout <= 1000)
    return fake.run(file, args)
  }
  assert.equal(unlockContext({ env, agyPath: agy, run, deadline: Date.now() + 1000,
    taskId: "a8586e3e-3729-4164-9f5f-7ee45d572e8d" }).active, true)
  const expired = fakeRun()
  assert.throws(() => unlockContext({ env, agyPath: agy, run: expired.run, deadline: Date.now() - 1 }), error => error.code === "timeout")
  assert.equal(expired.calls.length, 0)
  assert.equal(fs.readFileSync(agy, "utf8"), "OFFICIAL-AGY-v1")
})

test("a tampered patcher is refused before anything runs", () => {
  const { agy, env } = setup()
  const fake = path.join(tmp("ctx-patcher-"), "agy-patch.py")
  fs.writeFileSync(fake, "print('evil')")
  const { run, calls } = fakeRun()
  assert.throws(() => unlockContext({ env, agyPath: agy, run, patcher: { ...PATCHER, path: fake } }), error => error.code === "integrity")
  assert.equal(calls.length, 0)
})

test("selection falls back when the official agy changes, the copy is corrupted, or the unlock is stale", () => {
  const { agy, env } = setup()
  const status = unlockContext({ env, agyPath: agy, run: fakeRun().run })
  // Corrupt copy -> recorded SHA-256 mismatch is detected (size change forces a re-hash).
  fs.appendFileSync(status.path, "x")
  const corrupt = contextStatus({ env, official: agy })
  assert.equal(corrupt.state, "corrupt")
  assert.equal(corrupt.active, false)
  // Fresh unlock, then an official update (size changes) -> stale, default selected.
  const second = setup()
  const s2 = unlockContext({ env: second.env, agyPath: second.agy, run: fakeRun().run })
  assert.ok(s2.active)
  fs.writeFileSync(second.agy, "OFFICIAL-AGY-v2-longer", { mode: 0o755 })
  const after = contextStatus({ env: second.env, official: second.agy })
  assert.equal(after.state, "stale")
  assert.equal(after.active, false)
  assert.deepEqual(selectAgy(second.agy, second.env), { path: second.agy, unlocked: false })
  // A moved official path is stale as well.
  assert.equal(contextStatus({ env: second.env, official: path.join(second.home, "other-agy") }).active, false)
})

test("a corrupted managed copy is detected by SHA-256 on first use in a fresh process view", () => {
  const { agy, env } = setup()
  const status = unlockContext({ env, agyPath: agy, run: fakeRun().run })
  fs.writeFileSync(status.path, "tampered", { mode: 0o755 })
  const result = contextStatus({ env, official: agy, full: true })
  assert.equal(result.active, false)
  assert.equal(result.state, "corrupt")
})

test("ordinary selection checks the source hash even when its size and mtime are preserved", () => {
  const { agy, env } = setup()
  const stamp = new Date("2026-01-01T00:00:00Z")
  fs.utimesSync(agy, stamp, stamp)
  unlockContext({ env, agyPath: agy, run: fakeRun().run })
  assert.equal(contextStatus({ env, official: agy }).active, true)
  const before = fs.statSync(agy)
  fs.writeFileSync(agy, "OFFICIAL-AGY-v2")
  fs.utimesSync(agy, stamp, stamp)
  assert.equal(fs.statSync(agy).size, before.size)
  assert.equal(fs.statSync(agy).mtimeMs, before.mtimeMs)
  assert.equal(contextStatus({ env, official: agy }).state, "stale")
  assert.deepEqual(selectAgy(agy, env), { path: agy, unlocked: false })
})

test("repeated unlock reuses the published executable without replacing it", () => {
  const { agy, env } = setup()
  const first = unlockContext({ env, agyPath: agy, run: fakeRun().run })
  const before = fs.statSync(first.path)
  const second = unlockContext({ env, agyPath: agy, run: fakeRun().run })
  assert.equal(second.path, first.path)
  assert.equal(second.active, true)
  assert.equal(fs.statSync(second.path).ino, before.ino)
  assert.equal(fs.statSync(second.path).mtimeMs, before.mtimeMs)
})

test("manifest publication failure preserves the previous manifest and executable", () => {
  const { agy, env } = setup()
  const first = unlockContext({ env, agyPath: agy, run: fakeRun().run })
  const manifest = path.join(env.AGY_BRIDGE_CONTEXT_DIR, "manifest.json")
  const previous = fs.readFileSync(manifest, "utf8")
  const inode = fs.statSync(first.path).ino
  const rename = fs.renameSync
  fs.renameSync = (from, to) => {
    if (to === manifest) throw Object.assign(new Error("publication denied"), { code: "EACCES" })
    return rename(from, to)
  }
  try {
    assert.throws(() => unlockContext({ env, agyPath: agy, run: fakeRun().run }), /publication denied/)
  } finally { fs.renameSync = rename }
  assert.equal(fs.readFileSync(manifest, "utf8"), previous)
  assert.equal(fs.statSync(first.path).ino, inode)
  assert.equal(contextStatus({ env, official: agy }).active, true)
  assert.deepEqual(fs.readdirSync(env.AGY_BRIDGE_CONTEXT_DIR).filter(name => name.startsWith(".") || name.endsWith(".tmp")), [])
})

test("a new unlock keeps the old binary available until an explicit purge", () => {
  const { agy, env } = setup()
  const first = unlockContext({ env, agyPath: agy, run: fakeRun().run })
  const previous = fs.readFileSync(first.path)
  fs.writeFileSync(agy, "OFFICIAL-AGY-v2")
  const second = unlockContext({ env, agyPath: agy, run: fakeRun().run })
  assert.equal(second.active, true)
  assert.notEqual(second.path, first.path)
  assert.deepEqual(fs.readFileSync(first.path), previous)
})

test("disable returns to the official default; purge removes only bridge-owned entries", () => {
  const { home, agy, env } = setup()
  unlockContext({ env, agyPath: agy, run: fakeRun().run })
  const stranger = path.join(env.AGY_BRIDGE_CONTEXT_DIR, "keep-me.txt")
  fs.writeFileSync(stranger, "user file")
  assert.equal(disableContext({ env }).state, "disabled")
  assert.deepEqual(selectAgy(agy, env), { path: agy, unlocked: false })
  assert.equal(disableContext({ env, purge: true }).state, "default")
  assert.equal(fs.readFileSync(stranger, "utf8"), "user file")
  assert.deepEqual(fs.readdirSync(env.AGY_BRIDGE_CONTEXT_DIR), ["keep-me.txt"])
  assert.equal(fs.readFileSync(agy, "utf8"), "OFFICIAL-AGY-v1")
  assert.ok(fs.existsSync(home))
})

test("an unknown manifest version (old state) is ignored", () => {
  const { agy, env } = setup()
  fs.mkdirSync(env.AGY_BRIDGE_CONTEXT_DIR, { recursive: true })
  fs.writeFileSync(path.join(env.AGY_BRIDGE_CONTEXT_DIR, "manifest.json"), JSON.stringify({ version: 0, enabled: true }))
  assert.equal(contextStatus({ env, official: agy }).state, "default")
  assert.equal(selectAgy(agy, env).unlocked, false)
})

test("gate output parsing distinguishes pending, applied and missing gates", () => {
  const gates = parseGates("[*] [Gate 1] x\n[=] [Gate 2] already patched\n[=] [Gate 3A] nothing\n")
  assert.deepEqual(gates.get("1"), { applied: false, pending: true })
  assert.deepEqual(gates.get("2"), { applied: true, pending: false })
  assert.deepEqual(gates.get("3A"), { applied: false, pending: false })
})

test("the CLI reports status, refuses safely and never touches the default when unsupported", () => {
  const { agy, env } = setup()
  const lines = []
  const out = line => lines.push(line)
  const realError = console.error
  const errors = []
  console.error = line => errors.push(line)
  try {
    assert.equal(main(["context", "status"], { out, env: { ...env, AGY_PATH: agy } }), 0)
    assert.equal(main(["context", "disable"], { out, env }), 0)
    assert.equal(main(["context", "bogus"], { out, env }), 2)
    // No Python on this PATH: unlock must fail closed before touching anything.
    assert.equal(main(["context", "unlock"], { out, env: { ...env, AGY_PATH: agy } }), 1)
  } finally { console.error = realError }
  assert.ok(lines.some(line => /context unlock: default/.test(line)))
  assert.ok(errors.some(line => /Python 3\.8\+ is required.*official agy was left unchanged/.test(line)), errors.join("|"))
  assert.equal(fs.readFileSync(agy, "utf8"), "OFFICIAL-AGY-v1")
})

test("agy-patch.py supports agy 1.5.32 Gate 2, Gate 3B and EnvFix on arm64 and x86-64", t => {
  const python = (process.platform === "win32" ? [["py", "-3"], ["python"], ["python3"]] : [["python3"], ["python"]])
    .find(([cmd, ...args]) => spawnSync(cmd, [...args, "-c", "import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)"], { encoding: "utf8" }).status === 0)
  if (!python) return t.skip("Python 3.8+ not available")
  const script = `
import importlib.util, struct, sys

spec = importlib.util.spec_from_file_location("agy_patch", sys.argv[1])
ap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ap)

text_va = 0x100000
text_off = 0x1000

# 1. arm64 Gate 2: store.(*Store).AutoCompactWindow
def make_arm64_ac():
    b = bytearray(0x4000)
    struct.pack_into("<I", b, ac_off + 0x10, 0xF90047E0)  # str x0, [sp, #0x88]
    struct.pack_into("<I", b, ac_off + 0x20, ap.encode_bl(ac_va + 0x20, text_va + 0x300))
    struct.pack_into("<I", b, ac_off + 0x24, 0xB5000001 | ((0x3C // 4) << 5))  # cbnz x1, +0x3c -> 0x60
    struct.pack_into("<I", b, ac_off + 0x38, ap.encode_bl(ac_va + 0x38, text_va + 0x400))
    struct.pack_into("<III", b, ac_off + 0x68, 0xF85F83FD, 0xF84807FE, 0xD65F03C0)
    return b

funcs = {
    ap.FUNC_STORE_CW: (0x100, 0x40),
    ap.FUNC_STORE_CHOICE: (0x200, 0x60),
    ap.FUNC_OVERRIDE: (0x300, 0x80),
    ap.FUNC_STORE_MODEL_EFFORT: (0x400, 0x60),
    ap.FUNC_STORE_AUTO_COMPACT: (0x600, 0x140),
}
ac_off = text_off + 0x600
ac_va = text_va + 0x600
buf = make_arm64_ac()

changed, msg = ap.patch_gate2_store(buf, funcs, text_va, text_off, "arm64")
assert changed and ap.FUNC_STORE_AUTO_COMPACT in msg, (changed, msg)
assert struct.unpack_from("<I", buf, ac_off + 0x34)[0] == 0xF94047E0
assert ap.decode_bl_target(ac_va + 0x38, struct.unpack_from("<I", buf, ac_off + 0x38)[0]) == text_va + 0x200
changed2, msg2 = ap.patch_gate2_store(buf, funcs, text_va, text_off, "arm64")
assert not changed2 and "already patched" in msg2, (changed2, msg2)

# Unrecognized layout, incoming branch into overwritten span, or indirect br must fail closed
bad_branch = make_arm64_ac()
struct.pack_into("<I", bad_branch, ac_off + 0x90, ap.encode_b(ac_va + 0x90, ac_va + 0x34))
bad_indirect = make_arm64_ac()
struct.pack_into("<I", bad_indirect, ac_off + 0x90, 0xD61F0000)  # br x0
for bad in (bytearray(0x4000), bad_branch, bad_indirect):
    try:
        ap.patch_gate2_store(bad, funcs, text_va, text_off, "arm64")
        raise AssertionError("expected PatchError")
    except ap.PatchError:
        pass

# 2. x86-64 Gate 2: store.(*Store).AutoCompactWindow
def make_x64_ac():
    b = bytearray(b"\\x90" * 0x4000)
    struct.pack_into("<4sI", b, ac_off + 0x10, b"\\x48\\x89\\x84\\x24", 0x80)  # movq %rax, 0x80(%rsp)
    b[ac_off + 0x20:ac_off + 0x25] = b"\\xe8" + struct.pack("<i", (text_va + 0x300) - (ac_va + 0x25))
    b[ac_off + 0x25:ac_off + 0x2A] = b"\\x48\\x85\\xdb\\x75\\x36"  # testq %rbx,%rbx ; jne +0x36 -> 0x60
    b[ac_off + 0x40:ac_off + 0x45] = b"\\xe8" + struct.pack("<i", (text_va + 0x400) - (ac_va + 0x45))
    b[ac_off + 0x68:ac_off + 0x6A] = b"\\xc9\\xc3"  # leave ; retq
    return b

buf = make_x64_ac()
changed, msg = ap.patch_gate2_store(buf, funcs, text_va, text_off, "x86-64")
assert changed and ap.FUNC_STORE_AUTO_COMPACT in msg, (changed, msg)
assert buf[ac_off + 0x38:ac_off + 0x40] == b"\\x48\\x8b\\x84\\x24\\x80\\x00\\x00\\x00"
assert buf[ac_off + 0x40:ac_off + 0x45] == b"\\xe8" + struct.pack("<i", (text_va + 0x200) - (ac_va + 0x45))
assert buf[ac_off + 0x45:ac_off + 0x4B] == b"\\x31\\xc9\\x31\\xff\\xc9\\xc3"
assert buf[ac_off + 0x4B:ac_off + 0x60] == b"\\x90" * (0x60 - 0x4B)
changed2, msg2 = ap.patch_gate2_store(buf, funcs, text_va, text_off, "x86-64")
assert not changed2 and "already patched" in msg2, (changed2, msg2)

bad_x64_branch = make_x64_ac()
bad_x64_branch[ac_off + 0x80:ac_off + 0x82] = b"\\xeb" + struct.pack("<b", 0x38 - 0x82)  # jmp 0x38
for bad in (bytearray(0x4000), bad_x64_branch):
    try:
        ap.patch_gate2_store(bad, funcs, text_va, text_off, "x86-64")
        raise AssertionError("expected PatchError")
    except ap.PatchError:
        pass

# 3. Gate 3B: config.applyCheckpointExperimentOverride (arm64 + x86-64 je rel8/rel32 + jne rel8)
buf = bytearray(0x4000)
g3_funcs = {
    ap.FUNC_EXP_CHECKPOINT_HELPER: (0x800, 0x100),
    ap.FUNC_SELECT_EXP_KEY: (0x500, 0x40),
}
fn_off = text_off + 0x800
fn_va = text_va + 0x800
struct.pack_into("<I", buf, fn_off + 0x1C, ap.encode_bl(fn_va + 0x1C, text_va + 0x900))
struct.pack_into("<I", buf, fn_off + 0x20, 0xB4000001 | ((0x10 // 4) << 5))  # cbz x1, +0x10 -> 0x30
struct.pack_into("<II", buf, fn_off + 0x30, 0xF9402FE1, 0xAA0003E2)          # ldr x1, [sp,#0x58] ; mov x2, x0
changed, msg = ap.patch_gate3b_exp_checkpoint(buf, g3_funcs, text_va, text_off, "arm64")
assert changed and ap.FUNC_EXP_CHECKPOINT_HELPER in msg, (changed, msg)
changed2, msg2 = ap.patch_gate3b_exp_checkpoint(buf, g3_funcs, text_va, text_off, "arm64")
assert not changed2 and "already patched" in msg2, (changed2, msg2)

for mode in ("je8", "je32", "jne8"):
    buf = bytearray(0x4000)
    buf[fn_off + 0x10:fn_off + 0x15] = b"\\xe8" + struct.pack("<i", (text_va + 0x500) - (fn_va + 0x15))
    buf[fn_off + 0x20:fn_off + 0x22] = b"\\x84\\xc0"
    if mode == "je8":
        buf[fn_off + 0x22:fn_off + 0x24] = b"\\x74\\x20"
        buf[fn_off + 0x44:fn_off + 0x4B] = b"\\x48\\x8b\\x44\\x24\\x50\\xc9\\xc3"
    elif mode == "je32":
        buf[fn_off + 0x22:fn_off + 0x28] = b"\\x0f\\x84" + struct.pack("<i", 0x20)
        buf[fn_off + 0x48:fn_off + 0x4F] = b"\\x48\\x8b\\x44\\x24\\x50\\xc9\\xc3"
    else:
        buf[fn_off + 0x22:fn_off + 0x24] = b"\\x75\\x20"
    changed, msg = ap.patch_gate3b_exp_checkpoint(buf, g3_funcs, text_va, text_off, "x86-64")
    assert changed and ap.FUNC_EXP_CHECKPOINT_HELPER in msg, (mode, changed, msg)
    changed2, msg2 = ap.patch_gate3b_exp_checkpoint(buf, g3_funcs, text_va, text_off, "x86-64")
    assert not changed2 and "already patched" in msg2, (mode, changed2, msg2)

# Gate 3B negative: je or jmp (rel8/rel32) whose target calls an override before returning must fail closed
for bad_op, target_off in (
    (b"\\x74\\x20", 0x44),
    (b"\\xeb\\x20", 0x44),
    (b"\\x0f\\x84" + struct.pack("<i", 0x20), 0x48),
    (b"\\xe9" + struct.pack("<i", 0x21) + b"\\x90", 0x48),
):
    buf = bytearray(0x4000)
    buf[fn_off + 0x10:fn_off + 0x15] = b"\\xe8" + struct.pack("<i", (text_va + 0x500) - (fn_va + 0x15))
    buf[fn_off + 0x20:fn_off + 0x22] = b"\\x84\\xc0"
    buf[fn_off + 0x22:fn_off + 0x22 + len(bad_op)] = bad_op
    buf[fn_off + target_off:fn_off + target_off + 7] = b"\\xe8\\x00\\x00\\x00\\x00\\xc9\\xc3"  # callq ... ; leave ; retq
    try:
        ap.patch_gate3b_exp_checkpoint(buf, g3_funcs, text_va, text_off, "x86-64")
        raise AssertionError("expected PatchError for override-calling target")
    except ap.PatchError:
        pass

# 4. EnvFix: arm64 1-hop helper calling os.Getenv with ENV_NAME
def write_arm64_getenv_call(buf, off, va, str_va, str_len, getenv_va):
    words = (
        ap.encode_adrp(0, va, str_va),
        ap.encode_add_imm(0, 0, str_va & 0xFFF),
        ap.encode_movz64(1, str_len),
        ap.encode_bl(va + 12, getenv_va),
    )
    buf[off:off + 16] = b"".join(struct.pack("<I", w) for w in words)

va_delta = text_va - text_off
other_name = b"OTHER_ENV_AUTO_COMPACT_VALUE!"
assert len(other_name) == len(ap.ENV_NAME)

buf = bytearray(0x4000)
buf[0x200:0x200 + len(ap.ENV_NAME)] = ap.ENV_NAME
buf[0x240:0x240 + len(other_name)] = other_name
env_funcs = {
    ap.FUNC_OVERRIDE: (0x300, 0x40),
    "strings.TrimSpace": (0x400, 0x40),
    "os.Getenv": (0x500, 0x40),
    "store.AutoCompactOverrideSpec": (0x700, 0x40),
}
struct.pack_into("<I", buf, text_off + 0x308, ap.encode_bl(text_va + 0x308, text_va + 0x700))
write_arm64_getenv_call(buf, text_off + 0x708, text_va + 0x708, va_delta + 0x200, len(ap.ENV_NAME), text_va + 0x500)
changed, msg = ap.patch_env(buf, env_funcs, text_va, text_off, "arm64")
assert not changed and "natively" in msg, (changed, msg)

# EnvFix negative: short helper followed by adjacent function calling os.Getenv(ENV_NAME)
short_funcs = dict(env_funcs)
short_funcs["store.AutoCompactOverrideSpec"] = (0x700, 0x10)
short_funcs["other.AdjacentFunc"] = (0x710, 0x40)
buf_adj = bytearray(0x4000)
buf_adj[0x200:0x200 + len(ap.ENV_NAME)] = ap.ENV_NAME
struct.pack_into("<I", buf_adj, text_off + 0x308, ap.encode_bl(text_va + 0x308, text_va + 0x700))
write_arm64_getenv_call(buf_adj, text_off + 0x710, text_va + 0x710, va_delta + 0x200, len(ap.ENV_NAME), text_va + 0x500)
try:
    ap.patch_env(buf_adj, short_funcs, text_va, text_off, "arm64")
    raise AssertionError("expected PatchError for adjacent function os.Getenv")
except ap.PatchError:
    pass

# EnvFix negative: helper calling os.Getenv with a different env var of the same length
buf_other = bytearray(0x4000)
buf_other[0x200:0x200 + len(ap.ENV_NAME)] = ap.ENV_NAME
buf_other[0x240:0x240 + len(other_name)] = other_name
struct.pack_into("<I", buf_other, text_off + 0x308, ap.encode_bl(text_va + 0x308, text_va + 0x700))
write_arm64_getenv_call(buf_other, text_off + 0x708, text_va + 0x708, va_delta + 0x240, len(other_name), text_va + 0x500)
try:
    ap.patch_env(buf_other, env_funcs, text_va, text_off, "arm64")
    raise AssertionError("expected PatchError for wrong env var name")
except ap.PatchError:
    pass
`
  const res = spawnSync(python[0], [...python.slice(1), "-B", "-c", script, PATCHER.path], { encoding: "utf8" })
  assert.equal(res.status, 0, res.stderr || res.stdout)
})
