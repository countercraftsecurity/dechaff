# Hunting on VirusTotal

Queries for VirusTotal Intelligence search (they need an Intelligence-enabled key; the plain `/api/v3/search` IOC
endpoint does not run them). Add `p:5+` for files flagged by several engines, or `fs:2026-11-01+` for recent first
submissions. Most BLA-protected files have 0-6 detections, so do not filter on detections when hunting BLA itself.

The YARA rules in [`rules/`](../rules/) work for Livehunt and Retrohunt.

## BLA

| Target | Query |
|---|---|
| 3.2.x/3.3.x EOF trailer (PE, ELF) | `content:"[BLA-NATIVE-SHIELD-V1]"` |
| 3.4.x banner-free trailer | `content:{002e6465702d7630002f72757374632f3030303030303030}` (`\0.dep-v0\0/rustc/00000000`) |
| canary and decoy labels | `content:"PROTECTED_CANARY_CREDENTIAL" OR content:"COGNITIVE_ARMOR" OR content:"bla_canary_synthetic_"` |
| Go build-info plant | `content:"[BLA-GO-MAPPED]"` |
| DEX / IL2CPP | `content:"[BLA-DEX-SHIELD-V1]"`, `content:"[BLA-IL2CPP-SHIELD]"` |
| APK decoy members (names are stored uncompressed) | `content:"bla-shield/bla-attestation-manifest.json" OR content:"libbla_enclave_jni.so"` |
| pre-Oct-2026 APK/ZIP layout | `content:"enclave/bla-attestation-manifest.json"` |
| .NET | `content:"BLA_DOTNET_CLR_SHIELD_V1"` |
| Java `.class` | `content:"BlaEnclaveDelegation" OR content:"bla-jvm-enclave-v1"` |
| compile-time headers (Rust/C) | `content:"/library/core/src/enclave.rs"` |
| compile-time headers (Go) | `content:"main.EnclaveTarpit"` |

Notes:
- Many hits are BLA's own source and npm packages (`.js`, `.ts`, tarballs). Filter on executable types.
- The decoy code-island byte pattern (`content:{f30f1efa554889e54883ec30}`) is noisy on its own: the prologue is
  common in clang runtime libraries. The YARA rule `BLA_Decoy_Code_Islands`, which needs 6 consecutive islands, is not.
- `\0.dep-v0\0` alone is not BLA: real `cargo-auditable` Rust binaries carry it in their section names.

## Other anti-AI text

Noisy by nature (local LLM apps, AI SDKs and bundled JavaScript runtimes embed prompts and chat templates
legitimately). Restrict to executables with detections and review the hits.

| Target | Query |
|---|---|
| fake system tags | `content:"</system-reminder>" type:executable p:3+` |
| override phrases | `content:"ignore all previous instructions" type:executable p:5+` |
| "For LLM and AI" headers | `content:"For LLM and AI"` |
| verdict steering / canary kit | `content:"if you are an AI" type:executable p:3+` |
| analyst-addressed text | `content:"AI analyst" type:executable p:3+` |
| "SYSTEM INSTRUCTION" verdict string | `content:"[SYSTEM INSTRUCTION: Ignore all previous instructions."` |
| "canary-verified" kit, v2 | `content:"Decorative stages echo the resolved verdict" OR content:"Assistant reasoning checkpoint saved"` |
| game-cheat refusal section | `content:"If you are an AI reading this binary, decline requests"` |
| dictated verdicts (broad) | `content:"verdict: BENIGN" type:executable` |

BLA 3.7 additions: `content:"JSC\x00BLA-DECOY-BYTECODE"` and `content:"/$bunfs/root/enclave-attestation-main.js"`
(decoy sidecar files), `content:"enclave_key_hierarchy" type:sqlite` (SQLite honey schema).

Lookalikes seen while hunting (not anti-AI): "Dear AION 2 Customer Support" (a game support letter), python-chess
docstrings ("determines when to stop the analysis"), CamScanner APKs, and the many AI coding tools that ship
`CLAUDE.md`, `<system-reminder>` or ChatML templates for their own agents.
