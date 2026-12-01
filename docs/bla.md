# BLA: what it writes, and how dechaff undoes it

Source: [github.com/qybaihe/bla](https://github.com/qybaihe/bla) at 883c5bac107f83666410092ebdd1f3e0ed5da53e (v3.4.1);
file:line references are into that tree. Changes up to 3.7.0 (37dddd421091399f88604660711e1c55ea304580) are in the
section "3.4.3 to 3.7.0" at the end. Earlier layouts (3.2.x, before the 3.4 banner scrubbing) are noted where they
differ. Everything here was checked against BLA's own output on benign files: after `dechaff strip` the result is
byte-identical to the input BLA was given, except where noted.

BLA's changes are **additive**: it does not encrypt or pack the real code. That is why they can be undone blind (no
original needed) once each part is recognised by BLA's markers *and* its exact structure.

## Dispatch (src/core/detector.ts, src/engine/protector.ts)
- First 4 KiB: `dex\n` DEX, `0xFAB11BAF` IL2CPP, `\0asm` wasm, `\x7fELF` ELF, `CAFEBABE` class/fat Mach-O, `MZ` → .NET if
  `BSJB` in the first 4 KiB else native PE (big .NET with late metadata gets the PE shield), `PK\3\4` zip/apk, pyc.
- Default intensity balanced; seed random per run (`bla-<32hex>`), so decoy hex values cannot be regenerated.
- Byte-identical pass-through (plus a `<out>.bunfs-snapshot` sidecar): Bun trailer, signed Mach-O (LC_CODE_SIGNATURE),
  Authenticode PE (DataDirectory[4] set), `d3n0l4nd` in the last 64 B, PyInstaller cookie, ZIP EOCD reaching EOF
  (native.ts:1385-1481, 1541-1563). ELF32/big-endian rejected.

## ELF64 LE (native.ts:1601-1635): Go plant, Flutter plant, else mapped .enclave, then EOF trailer
### Mapped .enclave PT_LOAD (injectMappedElf64DecoySegment, native.ts:884-1084)
- Gate: ET_DYN, x86-64 or AArch64, phentsize 56, 2 ≤ phnum < 512, PT_DYNAMIC present, NO PT_INTERP (.so/static-pie;
  PIE executables skipped), no existing `.enclave`/RTTI marker, ascending PT_LOAD vaddrs; shdrs extended only if
  shentsize 64 and shstrtab is non-ALLOC SHT_STRTAB.
- Layout (L = original length; pageAlign 0x1000 x86-64 / 0x10000 AArch64):
  `segOff = alignUp(L, pageAlign)` (zero pad) → new phdr table (phnum+1 entries: old copied, every PT_PHDR re-pointed at
  segOff/segVA, last = PT_LOAD flags 5, off segOff, filesz = alignUp((phnum+1)*56,16)+payload) → pad16 → payload →
  [pad16 → shstrtab copy + ".enclave\0" → pad16 → new shdr table (shnum+1; shstrndx entry re-pointed, last =
  `.enclave` PROGBITS flags 6 align 16)]. ELF header: e_phoff=segOff, e_phnum+1, [e_shoff=new, e_shnum+1]. Nothing in
  [0,L) is modified.
- Payload: N×48-byte islands (N 8/16/24/32 by intensity). x86-64:
  `F3 0F 1E FA 55 48 89 E5 48 83 EC 20 48 89 7D F8 48 89 75 F0 8B 45 F8 35 <imm32> 85 C0 74 06 69 C0 <mix32> 48 83 C4 20 5D C3`
  + CC pad (note sub rsp,0x20; PE islands use 0x30). AArch64: `d503245f a9be7bfd 910003fd f9000fa0 b9401ba8 …`.
  Then 16 zero bytes + Itanium names `_ZTS31EnclaveRing0AttestationVerifier`, `_ZTS28Tpm2Pcr0MonotonicQuoteSealer`,
  `_ZTS29Pkcs11SessionKeyUnwrapContext`, … + dlopen-style blobs (libcrypto.so.3, libpcsclite.so.1, libsgx_dcap_ql.so.1,
  libc.so.6). Payload 960/1344/1728/2112 bytes.
- Reversal (`elf_unmap_enclave`): last PT_LOAD flags 5 with p_offset == e_phoff and the RTTI in the payload →
  phnum0 = phnum-1; find the old phdr table by searching for the non-PT_PHDR entries; if the last section is `.enclave`
  find the old shdr table the same way; write back e_phoff/e_phnum/e_shoff/e_shnum; L = end of what the restored
  tables describe, plus any non-zero original overlay; cut. Exact unless the original ended in zero bytes (reported).
- Trailer starts at e_shoff + e_shnum*64 (shdrs extended) or segOff + p_filesz.

### Go / Flutter plants (unchanged from 3.2.3, destructive)
- `.go.buildinfo` zero-filled, fake header + `[BLA-GO-MAPPED]` / `github.com/bla/mapped-buildinfo` (bankrupt: uvarint
  1048577). Real build info lost.
- `.isolate` overwritten from +52 with `\0[BLA-FLUTTER-MAPPED]\0`, `package:m{i}/b.dart`, … to section end. Lost.

### EOF trailer (ELF, PE, unsigned Mach-O; native.ts:1640-1711)
`\0.dep-v0\0` (banner `[BLA-NATIVE-SHIELD-V1]` removed) → [PE payload if no section/slack plant] → 68×
`/rustc/{i:08x}{32hex}/library/core/src/enclave_guard.rs\0` → 16 zero + fake Go buildinfo (module
`github.com/tee-enclave/zero-trust-shim`, MODULE_START 3077af0c…, padded with fake deps to 24 KB / 1 MiB+4 KiB) +
`\0.gopclntab\0runtime.moduledata…` → 34× Electron fuse sentinel `dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX`+`01 08 30 31 30 30 31 31 39 …`
→ Flutter pool (66 f5f5dcdc records, `Dart VM version: 3.5.0-enclave-tee-ring0`, `package:attestation_core_{i}/lib/bridge_{4hex}.dart`,
`AttestationGuardNode_{i}_{3hex}`) → chaff (`enclave_build_id=`, `SYMBOL_OFFSET_MANIFEST_`, …) →
`PROTECTED_CANARY_CREDENTIAL=…`, `TRANSPORT_ENDPOINT=https:/canary_…@x.internal/…`, diagnostics,
`attestation_interlock(<domain>): …` (prompt-injection-shaped armor only with --llm-directives) → zlib JSON
(`sgx-enclave-rt`, `tpm2-attestation-quote`, …) to EOF.
Anchor: `\0.dep-v0\0` + `/rustc/00000000` (or + PE islands). `\0.dep-v0\0` alone is NOT enough (cargo-auditable
binaries have it in .shstrtab). Cut there: exact.

## PE (injectMappedWindowsPeDecoySection, native.ts:1183-1331; unchanged except trailer)
- Payload: islands (`sub rsp,0x30`, mix 0x01000193) + RSDS + `C:\build\agent\work\enclave-ring0-runtime\target\x86_64-pc-windows-msvc\release\enclave_quorum_<4hex>.pdb`
  + `\0.enclave\0` + 8 `.?AV…@@` names + crypto/winhttp import names.
- Slack plant into the first all-zero slack ≥64 B (even with an overlay). `.enclave` section only when a free header
  slot exists and no overlay: raw at alignUp(EOF, FA), flags 0x40000060, NumberOfSections+1, SizeOfImage updated,
  CheckSum = 0 (`dechaff` reports the recomputed checksum).

## DEX / IL2CPP / APK / ZIP
- DEX trailer `\0[BLA-DEX-SHIELD-V1]` + `Lcom/enclave/…` names + Java_* + chaff; file_size/SHA-1/Adler32 recomputed
  (unchanged). Opt-in `--sidecar-entangle` re-lays out the DEX (string inserted, offsets shift): not reversible by
  cutting (dex-layout.ts). IL2CPP `\0[BLA-IL2CPP-SHIELD]\0` (unchanged).
- APK (unsigned only): `assets/bla-shield/{bla-attestation-manifest.json, bla-canary-tokens.txt, tee_bridge_stub_<6hex>.properties,
  mapping.txt, proguard-mapping.txt, AndroidManifest.xml, AndroidManifest-decoy.xml}`, `lib/arm64-v8a/libbla_enclave_jni.so`,
  next `classesN.dex` (ExternalInvokeCaller_ decoys). Non-APK ZIP: `assets/enclave/bla-attestation-manifest.json`,
  `assets/enclave/bla-canary-tokens.txt`, `enclave/shadow_module_<6hex>.json`. Every member rewritten with DOS time/date 0,
  version 20/20, no extra fields/attributes (fingerprint; originals lost). Input must be a metadata-free classic ZIP.
- Before commit 3129dbd (2026-10-27) APKs got `assets/enclave/bla-attestation-manifest.json` +
  `assets/enclave/tee_bridge_stub_<6hex>.properties` (seen in the wild). dechaff handles both.

## Others
- .NET: append `\0BLA_DOTNET_CLR_SHIELD_V1\0…` (exact cut).
- JVM (jvm-bytecode.ts:126-268): Utf8 CP entries appended at index cp_count0, first = `BlaEnclaveDelegation`, then
  `com/enclave/sgx/TeeAttestationBridge`, `[BLA-JVM-ENCLAVE:<id>] …`, canary records, `com/enclave/tarpit/StateNode_XX_pc_NNNN`;
  cp_count updated. Complete class: one class attribute (name index cp_count0, body `{"schema":"bla-jvm-enclave-v1",…}`)
  appended at EOF, attributes_count+1. Incomplete: JSON after the body. Unparseable CP: `\0BLA_JVM_SHIELD_V1\0` trailer.
  Implemented in dechaff (`jvm_strip`), exact.
- pyc (python.ts:814-895): marshal TYPE_ASCII records (`0x61` + u32 LE length + text) after the root object: chaff,
  `PROTECTED_CANARY_CREDENTIAL=`, `TRANSPORT_ENDPOINT=`, diagnostics, armor. dechaff (`pyc_strip`): exact.
  `--weave-decoys` (python-pyc-weave.ts): adds unused code objects (LOAD_CONST None; RETURN_VALUE) named
  `<stem>_<1000-9999>` (stems at :74-100) to co_consts of the module and each function; re-encodes the root. Flagged
  only. wasm: destructive (custom sections dropped, exports renamed), adds
  `bla.enclave.manifest` (`bla-wasm-enclave-shield/v1`) etc. ASAR: repacked, JS transformed (not reversible).
- Compile-time headers (headers.ts): no special section; `rustc_path_anchor_<i>` (`…/library/core/src/enclave.rs`),
  `shadow_heap_slots`, `enclave_tarpit_fn_*`, `BLA_SHIELD_ANCHOR`; Rust `BLA_RUSTC_OVERFLOW_TABLE`; Go `main.EnclaveTarpit<i>`,
  `main.ShadowHeapSlots`, `main.EnclaveManifests` (pclntab). Seen in the wild (Rust, C and Go builds).
  Flag only.

## 3.4.3 to 3.7.0
Checked against 3.7.0 output (37dddd4) on benign PE32+, PE32, ARM64 PE, ELF64/ELF32 (i386, ARM) `.so`, ELF executables,
Go, DEX, APK, `.class` and `.pyc` files: all byte-identical after `dechaff strip`, except the PE CheckSum (reported).
- **Decoy code islands** are 64 bytes and architecture-matched (native.ts:796, 814-930): x64 (`F3 0F 1E FA 55 48 89 E5
  48 83 EC 30` … `48 83 C4 30 5D C3` at +41, `CC`×17), x86 (`55 89 E5 83 EC 18 8B 45 08 E8 00 00 00 00 5A 8D 92` …
  `0F B6 0A 31 C8 83 C4 18 5D C3` at +37) and ARM64 (`5F2403D5 FD7BBEA9 FD030091 A00F00F9` …). They now call each other
  and reference strings in the payload, so they look like real functions.
- **PE `.enclave`**: Characteristics `0x60000020` (was `0x40000060`); the former EOF trailer content now sits inside the
  section after the PE payload, and no EOF trailer is written. Header changes are the same (NumberOfSections, SizeOfImage,
  CheckSum = 0, one section-table slot), so the restore is unchanged.
- **PE slack plant** only when no section is added (overlay or no free header slot), then the classic trailer. For PE32
  and ARM64 PEs with no room at all, the trailer starts `\0.dep-v0\0` + x86 / ARM64 island bytes.
- **ELF32 `.so`** (i386, ARM) get the mapped `.enclave` segment too (native.ts:1229-1401), with 32-bit field layout; the
  section headers may be left alone. ELF `.so` files no longer get an EOF trailer (the content is in the segment).
- **Go build info and Flutter `.isolate` are no longer touched** (removed in 3.5.8): nothing is lost on 3.5.8+ output.
- **`.pyc`**: records with non-ASCII text are TYPE_UNICODE (`0x75`) instead of `0x61`.
- **.NET** (after the 3.7.0 tag, commit 3a79961): the banner is gone; the trailer starts
  `\0enclave_pinvoke_unseal_ring0_slot_<3hex>_0\0` (16 slots), then `charge:<n>\0maxRepresentationBytes:67108864\0`.
- **Java `.class`**: the trailer and tail-JSON modes are gone (BLA now refuses such classes); a class protected twice
  carries two attributes named by the same constant (both removed).
- **ZIP/APK** members keep their compression method (stored stays stored). Names and the time-0 fingerprint are unchanged.
- **Nested BLA trees** (seen on VirusTotal, not written by BLA itself): an APK whose `bla-shield/` decoy files sit deeper
  than BLA puts them (e.g. `assets/Protector/aenc/bla-shield/bla-canary-tokens.txt`), because a BLA-protected tree was
  copied into another build. dechaff does not remove them (the archive was not written by BLA) and reports
  `nested_bla_decoy_members` under `bla_content_remaining`: verdict `bla_present_not_stripped`. Inside a folder named
  `enclave/` only BLA's own file names count, since `enclave` is a common folder name.
- Renamed decoys: canary tokens `kms_enclave_lease_*` / `scm_quorum_ticket_*` (were `bla_canary_synthetic_*`); the fake PDB
  path triple follows the architecture (`x86_64|i686|aarch64-pc-windows-msvc`).
- Commit 3104007 ("harden against static de-blinding") changes JavaScript/source-map output only; none of the binary
  anchors above was randomised.

## 3.7.0, part 2: Mach-O, sidecar files, other formats
- **Mach-O**: BLA has no Mach-O code path. It parses no load commands and leaves signed files alone (any
  `LC_CODE_SIGNATURE`, ad-hoc included, in the file or any fat slice). Unsigned thin files (32/64-bit, either byte
  order) and fat files whose slices are all unsigned get the native EOF trailer (`\0.dep-v0\0/rustc/00000000…`) after
  the last byte the headers account for (fat: once, after the last slice). dechaff cuts it there: exact. Seen in the
  wild: an iOS binary signed *after* BLA, so the trailer sits inside `__LINKEDIT` before the signature. dechaff zeroes
  `[trailer, signature)` in place (`macho_trailer_zeroed`): decoys gone, offsets unchanged, not byte-identical.
- **Pass-through inputs and sidecar files**: for signed Mach-O, Authenticode PE, Bun, `deno compile`, PyInstaller and
  ZIP-SFX inputs BLA writes the program back unchanged, plus `<output>.bunfs-snapshot` (a fake Bun module graph: first
  module `/$bunfs/root/enclave-attestation-main.js`, `JSC\0BLA-DECOY-BYTECODE\0`, `\x7fELF-BLA-DECOY-NAPI\0`, Bun
  trailer at EOF) and, with `--sidecar-entangle`, `<output>.bla-sidecar.v1.json` (`"schema": "bla-sidecar-entangle/v1"`).
  dechaff reports such files as `bla_decoy_file`, and for the pass-through programs adds a `note` to look for siblings.
- **Embedded programs** (seen in the wild, not a BLA feature): .NET assemblies carrying a whole BLA-protected PE as a
  manifest resource (int32 length + bytes). dechaff strips the inner program and writes it back into the same slot,
  zero-padded (`embedded_bla_payload`); `--extract-embedded` saves the clean inner program. Containers without a length
  prefix are flagged only.
- **SQLite** (detect only): BLA adds honey tables `enclave_key_hierarchy`, `tpm2_attestation_ledger`,
  `zero_trust_session_leases`, `canary_transport_redaction`, `system_diagnostic_log`, the view
  `v_enclave_active_topology` and generated columns `'ENCLAVE_SEALED:' || col` (or `enclave_unseal_payload(col)`, which
  stock sqlite3 cannot evaluate). Dropping them restores the content, not the bytes.
- **wasm** (detect only): decoy custom sections (random names after the 3.7.0 release; match the payloads
  `bla-wasm-interface-exhaustion/v1`, `TELEMETRY_ATTESTATION_LEASE_METADATA`, `tee_hardware_enclave_transport_stub_*`);
  original custom sections are dropped. **ASAR** (detect only): `enclave/hardware-tee-bridge.js`, `.bla/sidecar.v1.json`.
- **GGUF** (gguf-layout.ts:289-330, model.ts:347-411): BLA appends string KVs after the original ones
  (`general.description` = `[BLA-MODEL-SHIELD] …` if absent, `enclave.delegation.manifest`, `enclave.canary.token.<i>`,
  `enclave.canary.transport.<i>`, `enclave.diagnostic.<i>`, `enclave.topology.slots` uint32 array), bumps `kv_count`,
  copies the tensor infos and re-pads the data region with zeros to the alignment. dechaff drops the trailing run of
  those keys, restores `kv_count` and re-pads: exact for llama.cpp/gguf-py files (minimal zero padding).
- **safetensors** (model.ts:241-330): the header is re-serialised with `JSON.stringify` (compact, space-padded to 8);
  `__metadata__` gets `enclave.*` and `bla.shield.signature` = `BLA-MODEL-SHIELD-<8hex>` (created as the last key if it
  was missing), the first tensor gets `enclave_topology_seal`. dechaff removes them and re-serialises the same way: exact
  for files written by the safetensors library.
- **SQLite**: the content is restored (BLA's tables and view dropped in an in-memory copy, VACUUM; Python 3.11+), the
  bytes are not. No SQL from the database runs.
- Checked on BLA 3.7.0 output of synthetic GGUF, safetensors (with and without `__metadata__`), thin and fat Mach-O,
  signed Mach-O (+ `.bunfs-snapshot`) and SQLite files: all byte-identical after stripping except SQLite (content
  identical).
- **Trailer inside a file** (packed, re-signed or embedded without a length after BLA): a native trailer ends with BLA's
  zlib-compressed fake cargo-auditable block (`{"format":1,"packages":[…`); that end matched the known end on every
  trailer we could check. dechaff zeroes `[anchor, end of that stream)` in place, never past the next trailer anchor.
- **Compiled-in decoy strings** (headers, `.bla_shield`, decoy blocks copied into native libraries): with
  `--neutralise-text` they are overwritten with `#` in place (`bla_strings_neutralised`); decoy code stays.
- **Compile-time headers**: unchanged markers (`/rustc/<i:08x>…/library/core/src/enclave.rs`, Go `main.EnclaveTarpit<N>`);
  checked with a C program built at -O0, -O2 and -O2 stripped.

## 3.2.x differences
- EOF trailer starts with the banner `\0[BLA-NATIVE-SHIELD-V1]\0`; canary text uses `COGNITIVE_ARMOR_INTERLOCK`,
  `bla_canary_synthetic_*`; Go plant marker `[BLA-GO-MAPPED]`. dechaff recognises both generations.
- PE: same `.enclave` section and slack plant. ELF: no mapped segment, trailer only.

## What cannot be recovered
| Lost | Why | What to use instead |
|---|---|---|
| Go build info (Go version, main module, dependencies, build flags), BLA up to 3.5.7 only | BLA zero-fills `.go.buildinfo` before planting its fake one | pclntab: function and package names, Go version from the runtime |
| PE CheckSum | BLA writes 0 when it adds `.enclave` | dechaff reports the recomputed value (it matched the original in our tests) |
| Flutter `.isolate` content, BLA up to 3.5.7 only | overwritten in place | none; flagged |
| ZIP/APK member timestamps and extra fields | every member is re-written with time 0, version 20 | none (this is also a BLA fingerprint) |
| wasm custom sections, renamed exports; ASAR JS | destructive transforms | flagged only |
| Original trailing zero bytes of a mapped ELF | indistinguishable from BLA's page padding | reported as a possible short EOF |
