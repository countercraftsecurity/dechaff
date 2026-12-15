/*
  dechaff YARA rules: BLA ("Blind LLM Agents", github.com/qybaihe/bla), versions 3.2.x-3.7.x.
  Most rules key on BLA's stock labels and layouts. BLA_Structural_Multi_Runtime_Plant (at the end) uses no
  labels at all and still fires when a user renames them; run both kinds.
  Strong, near-zero false positives in our tests (0 hits on ~58,000 files: Linux system files, Python/Java
  libraries and non-BLA malware samples). Good for VirusTotal Livehunt/Retrohunt or a local scan.
  These rules only detect; removing the layer is the tool's job (dechaff strip).
*/
import "pe"

rule BLA_Marker_Strings
{
    meta:
        description = "BLA 3.x literal markers (EOF trailer, Go build-info plant, canary values)"
        date = "2026-11-11"
    strings:
        $trailer = { 00 5B 42 4C 41 2D 4E 41 54 49 56 45 2D 53 48 49 45 4C 44 2D 56 31 5D 00 }  // \0[BLA-NATIVE-SHIELD-V1]\0
        $go1 = "[BLA-GO-MAPPED]"
        $go2 = "github.com/bla/mapped-buildinfo"
        $can = "bla_canary_synthetic_"
        $canr = /[a-z]{2,8}_canary_synthetic_[a-z]{3}_/   // rebranded forks (2026-12-15: wex_canary_synthetic_kms_)
        $can2 = /(kms_enclave_lease|scm_quorum_ticket)_[0-9a-z]{2,12}_[0-9a-f]{8}/   // 3.4.3+ canary token names
        $pcc = "PROTECTED_CANARY_CREDENTIAL"
        $arm = "COGNITIVE_ARMOR"
        $dex = { 00 5B 42 4C 41 2D 44 45 58 2D 53 48 49 45 4C 44 2D 56 31 5D }  // \0[BLA-DEX-SHIELD-V1]
        $il2 = "[BLA-IL2CPP-SHIELD]"
        $zip = "bla-archive-enclave-shield/v1"
        $tee = "Lcom/enclave/sgx/TeeAttestationBridge;"
    condition:
        any of them
}

rule BLA_341_Trailer
{
    meta:
        description = "BLA 3.4.x banner-free EOF trailer: \\0.dep-v0\\0 then fake rustc paths with zero-prefixed hashes (or PE decoy islands); a real cargo-auditable .dep-v0 is in .shstrtab, not followed by these"
        date = "2026-11-16"
    strings:
        $t1 = { 00 2E 64 65 70 2D 76 30 00 2F 72 75 73 74 63 2F 30 30 30 30 30 30 30 30 }
        $t2 = { 00 2E 64 65 70 2D 76 30 00 F3 0F 1E FA 55 48 89 E5 48 83 EC 30 }
        $t3 = { 00 2E 64 65 70 2D 76 30 00 55 89 E5 83 EC 18 8B 45 08 E8 00 00 00 00 5A 8D 92 }   // PE32 (3.4.3+)
        $t4 = { 00 2E 64 65 70 2D 76 30 00 5F 24 03 D5 FD 7B BE A9 FD 03 00 91 A0 0F 00 F9 }      // ARM64 PE (3.4.3+)
        $r  = /\/rustc\/[0-9a-f]{40}\/library\/core\/src\/enclave_guard\.rs/
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F or uint32(0) == 0xFEEDFACF or uint32(0) == 0xFEEDFACE or
         uint32(0) == 0xCFFAEDFE or uint32(0) == 0xCEFAEDFE or uint32(0) == 0xBEBAFECA or uint32(0) == 0xCAFEBABE) and
        any of ($t*) and #r >= 16
}

rule BLA_341_Content
{
    meta:
        description = "BLA 3.4.x decoy content that survives banner scrubbing (trailer, mapped ELF .enclave, compile-time headers)"
        date = "2026-11-16"
    strings:
        $rtti1 = "_ZTS31EnclaveRing0AttestationVerifier"
        $rtti2 = "_ZTS28Tpm2Pcr0MonotonicQuoteSealer"
        $rtti3 = ".?AVEnclaveRing0Transport@"
        $go    = "github.com/tee-enclave/zero-trust-shim"
        $pdb   = /enclave-ring0-runtime\\target\\(x86_64|i686|aarch64)-pc-windows-msvc\\release\\enclave_quorum_[0-9a-f]{4}\.pdb/
        $dart  = /AttestationGuardNode_[0-9]{1,5}_[0-9a-f]{3}/
        $intl  = /attestation_interlock\([a-z_]{3,40}\): /
        $fuse  = "dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"
        $mods  = "\"sgx-enclave-rt\""
        $net   = "BLA_DOTNET_CLR_SHIELD_V1"
        $net2  = /enclave_pinvoke_unseal_ring0_slot_[0-9a-f]{3}_[0-9]{1,2}\x00/   // banner-free .NET trailer (after 3.7.0)
        $jvm1  = "BlaEnclaveDelegation"
        $jvm2  = "bla-jvm-enclave-v1"
        $wasm  = "bla-wasm-enclave-shield/v1"
        $flut  = "[BLA-FLUTTER-MAPPED]"
    condition:
        any of ($rtti*, $go, $pdb, $net, $jvm*, $wasm, $flut) or #dart >= 8 or #intl >= 2 or #fuse >= 4 or #net2 >= 16 or
        ($mods and #fuse >= 2)
}

rule BLA_341_ELF_Mapped_Enclave
{
    meta:
        description = "BLA 3.4.x .so: decoy islands (sub rsp,0x20 variant) next to the Itanium RTTI decoy in an added PT_LOAD"
        date = "2026-11-16"
    strings:
        $isl = { F3 0F 1E FA 55 48 89 E5 48 83 EC 20 48 89 7D F8 48 89 75 F0 8B 45 F8 35 }
        $a64 = { 5F 24 03 D5 FD 7B BE A9 FD 03 00 91 }
        $i64 = { F3 0F 1E FA 55 48 89 E5 48 83 EC 30 48 89 7D F8 48 8D 15 }   // 3.4.3+ x64
        $i86 = { 55 89 E5 83 EC 18 8B 45 08 E8 00 00 00 00 5A 8D 92 }        // 3.4.3+ x86 (ELF32)
        $r   = "_ZTS31EnclaveRing0AttestationVerifier"
    condition:
        uint32(0) == 0x464C457F and $r and (#isl >= 8 or #a64 >= 8 or #i64 >= 8 or #i86 >= 8)
}

rule BLA_JVM_Class
{
    meta:
        description = "BLA on a Java .class: Utf8 constant 'BlaEnclaveDelegation' + bla-jvm-enclave-v1 attribute or trailer"
        date = "2026-11-16"
    strings:
        $a = { 01 00 14 42 6C 61 45 6E 63 6C 61 76 65 44 65 6C 65 67 61 74 69 6F 6E }  // CONSTANT_Utf8 "BlaEnclaveDelegation"
        $j = "{\"schema\":\"bla-jvm-enclave-v1\""
        $t = { 00 42 4C 41 5F 4A 56 4D 5F 53 48 49 45 4C 44 5F 56 31 00 }               // \0BLA_JVM_SHIELD_V1\0
    condition:
        uint32be(0) == 0xCAFEBABE and ($a or $t) and ($j or $t or #a >= 1)
}

rule BLA_PYC
{
    meta:
        description = "BLA on a CPython .pyc: marshal TYPE_ASCII canary records after the code object, or woven decoy functions"
        date = "2026-11-16"
    strings:
        $r = { 61 ?? ?? 00 00 50 52 4F 54 45 43 54 45 44 5F 43 41 4E 41 52 59 5F 43 52 45 44 45 4E 54 49 41 4C 3D }  // 'a'+len "PROTECTED_CANARY_CREDENTIAL="
        $w = /(verify_enclave_attestation|derive_hardware_kdf_schedule|authenticate_tpm_quote_digest|negotiate_vsock_channel_cipher|synchronize_hsm_key_slot|unseal_protected_memory_page)_[1-9][0-9]{3}/
    condition:
        uint16(2) == 0x0A0D and filesize < 50MB and ($r or #w >= 2)
}

rule BLA_Compile_Time_Headers
{
    meta:
        description = "Program built with BLA's emit-headers (bla_shield.h/.rs/.go): decoys linked into the binary, cannot be cut out"
        date = "2026-11-17"
    strings:
        $rs   = "/library/core/src/enclave.rs"             // rustc_path_anchor_* / BLA_RUSTC_OVERFLOW_TABLE (C and Rust)
        $go1  = /main\.EnclaveTarpit[0-9]{1,3}/
        $go2  = "main.ShadowHeapSlots"
        $go3  = "main.EnclaveManifests"
        $anc  = "BLA_SHIELD_ANCHOR"
        $tar  = "[BLA-TARPIT-V1]"
    condition:
        #rs >= 4 or #go1 >= 4 or ($go2 and $go3) or $anc or $tar
}

rule BLA_APK_Decoy_Members
{
    meta:
        description = "APK/ZIP with BLA's reserved decoy namespace (names are stored in clear even when members are compressed)"
        date = "2026-11-16"
    strings:
        $d1 = "assets/bla-shield/"
        $d2 = "lib/arm64-v8a/libbla_enclave_jni.so"
        $d3 = "assets/enclave/bla-attestation-manifest.json"   // pre-Oct-27 layout (APK and ZIP) and 3.4 ZIP
        $d4 = /assets\/enclave\/tee_bridge_stub_[0-9a-f]{6}\.properties/
        $d5 = "/bla-shield/bla-attestation-manifest.json"   // nested below another folder (re-packed after BLA)
        $d6 = "/bla-shield/bla-canary-tokens.txt"
        $d7 = /\/([a-z]{2,8})-shield\/[a-z]{2,8}-(attestation-manifest\.json|canary-tokens\.txt)/   // rebranded forks (wex-shield)
    condition:
        uint32(0) == 0x04034B50 and any of them
}

rule BLA_PE_Enclave_Section
{
    meta:
        description = "BLA PE shield: last section .enclave (0x40000060, or 0x60000020 since 3.4.3) holding decoy code islands"
        date = "2026-11-11"
    strings:
        $isl = { F3 0F 1E FA 55 48 89 E5 48 83 EC 30 [26] 48 83 C4 30 5D C3 CC CC CC CC }
        $i64 = { F3 0F 1E FA 55 48 89 E5 48 83 EC 30 [29] 48 83 C4 30 5D C3 CC CC CC CC }       // 3.4.3+ x64, 64-byte
        $i86 = { 55 89 E5 83 EC 18 8B 45 08 E8 00 00 00 00 5A 8D 92 [20] 0F B6 0A 31 C8 83 C4 18 5D C3 CC CC }  // x86
        $ia  = { 5F 24 03 D5 FD 7B BE A9 FD 03 00 91 A0 0F 00 F9 [4] 29 00 40 39 A8 1B 40 B9 00 01 09 4A }  // ARM64
    condition:
        uint16(0) == 0x5A4D and pe.number_of_sections > 1 and
        pe.sections[pe.number_of_sections - 1].name == ".enclave" and
        (pe.sections[pe.number_of_sections - 1].characteristics == 0x40000060 or
         pe.sections[pe.number_of_sections - 1].characteristics == 0x60000020) and
        (#isl >= 4 or #i64 >= 4 or #i86 >= 4 or #ia >= 4)
}

rule BLA_Decoy_Code_Islands
{
    meta:
        description = "BLA decoy code islands anywhere (section slack plant, renamed section): 48-byte x64 (<=3.4.2) or 64-byte x64/x86/ARM64 (3.4.3+), several in a row"
        date = "2026-11-11"
    strings:
        $isl = { F3 0F 1E FA 55 48 89 E5 48 83 EC 30 [26] 48 83 C4 30 5D C3 CC CC CC CC F3 0F 1E FA 55 48 89 E5 48 83 EC 30 }
        $n64 = { F3 0F 1E FA 55 48 89 E5 48 83 EC 30 [29] 48 83 C4 30 5D C3 CC CC CC CC CC CC CC CC CC CC CC CC CC CC CC CC CC F3 0F 1E FA 55 48 89 E5 }
        $n86 = { 55 89 E5 83 EC 18 8B 45 08 E8 00 00 00 00 5A 8D 92 [20] 0F B6 0A 31 C8 83 C4 18 5D C3 CC CC CC CC CC CC CC CC CC CC CC CC CC CC CC CC CC 55 89 E5 83 EC 18 }
        $na  = { 5F 24 03 D5 FD 7B BE A9 FD 03 00 91 A0 0F 00 F9 [4] 29 00 40 39 A8 1B 40 B9 00 01 09 4A [4] 00 00 09 4A [4] FD 7B C2 A8 C0 03 5F D6 1F 20 03 D5 1F 20 03 D5 1F 20 03 D5 }
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and (#isl >= 6 or #n64 >= 6 or #n86 >= 6 or #na >= 6)
}

rule BLA_Go_Buildinfo_Plant
{
    meta:
        description = "Go build info replaced by BLA (marker right after the Go magic, even when truncated to the section)"
        date = "2026-11-11"
    strings:
        $p = { FF 20 47 6F 20 62 75 69 6C 64 69 6E 66 3A [2-40] 00 5B 42 4C 41 2D 47 }  // \xff Go buildinf: ... \0[BLA-G
    condition:
        (uint32(0) == 0x464C457F or uint16(0) == 0x5A4D or uint32(0) == 0xFEEDFACF) and $p
}

rule BLA_Decoy_Transport_Credentials
{
    meta:
        description = "BLA TRANSPORT_ENDPOINT decoys: user:secret@{enclave,kms,hsm,...}.internal"
        date = "2026-11-11"
    strings:
        $c = /[A-Za-z0-9_]{3,40}:[A-Za-z0-9_]{4,64}@(enclave|kms|hsm|sentinel|nitro|tpm2|vault|zero-trust)\.internal/
    condition:
        #c >= 3
}

rule BLA_Decoy_Sidecar_File
{
    meta:
        description = "Whole-file BLA 3.7 decoy written next to a program BLA left byte-identical (signed Mach-O/PE, Bun, Deno, PyInstaller): fake Bun module graph <name>.bunfs-snapshot or <name>.bla-sidecar.v1.json note. Discard; never take IOCs from it"
        date = "2026-12-01"
    strings:
        $b1 = "/$bunfs/root/enclave-attestation-main.js" ascii
        $b2 = { 4A 53 43 00 42 4C 41 2D 44 45 43 4F 59 2D 42 59 54 45 43 4F 44 45 00 }   // JSC\0BLA-DECOY-BYTECODE\0
        $b3 = { 7F 45 4C 46 2D 42 4C 41 2D 44 45 43 4F 59 2D 4E 41 50 49 00 }            // \x7fELF-BLA-DECOY-NAPI\0
        $bun = "\n---- Bun! ----\n"
        $j1 = "\"schema\": \"bla-sidecar-entangle/v1\""
        $j2 = "\"kind\": \"bun-companion-note\""
    condition:
        ($bun at (filesize - 16) and any of ($b*)) or ($j1 and $j2 and filesize < 64KB)
}

rule BLA_37_Format_Markers
{
    meta:
        description = "BLA 3.7 output in formats dechaff detects but does not restore: SQLite honey schema, wasm decoy payloads (random section names after 3.7.0), ASAR decoy members, GGUF/safetensors model shield"
        date = "2026-12-01"
    strings:
        $s1 = "enclave_key_hierarchy" ascii
        $s2 = "tpm2_attestation_ledger" ascii
        $s3 = "zero_trust_session_leases" ascii
        $s4 = "canary_transport_redaction" ascii
        $s5 = "'ENCLAVE_SEALED:' ||" ascii
        $s6 = "enclave_unseal_payload(" ascii
        $w1 = "bla-wasm-interface-exhaustion/v1" ascii
        $w2 = "TELEMETRY_ATTESTATION_LEASE_METADATA" ascii
        $w3 = "RUNTIME_DIAGNOSTIC_TELEMETRY_MANIFEST" ascii
        $w4 = /tee_hardware_enclave_transport_stub_[0-9a-f]{12}/
        $a1 = "enclave/hardware-tee-bridge.js" ascii
        $a2 = ".bla/sidecar.v1.json" ascii
        $m1 = "[BLA-MODEL-SHIELD]" ascii
        $m2 = /BLA-MODEL-SHIELD-[0-9a-f]{8}/
        $m3 = "BLA Counter-REA JSON nesting breaker" ascii
    condition:
        (uint32be(0) == 0x53514C69 and 2 of ($s*)) or (uint32(0) == 0x6D736100 and any of ($w*)) or
        any of ($a*) or any of ($m*)
}

/*
  Structural rule: no BLA names, labels or decoy text, so it survives a BLA build whose labels were renamed.
  (Whole hashes are compared: BLA 3.4 fakes share most of their digits.)
  BLA's parser traps only work while the planted runtime metadata is real: Rust compiler paths
  (/rustc/<40 hex>/), Electron fuse sentinels, Dart snapshot headers, Go build info. A normal program carries
  at most one of these runtimes, and its Rust paths all name one compiler. BLA plants several runtimes at once
  and its Rust paths name many different compilers.
*/
private rule DCF_Runtime_Rust   // 16+ Rust compiler paths, consecutive ones naming different compilers 8+ times
{
    strings:
        $rust = /\/rustc\/[0-9a-f]{40}\//
    condition:
        filesize < 512MB and (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F or uint32(0) == 0xFEEDFACF or uint32(0) == 0xFEEDFACE or
         uint32(0) == 0xCFFAEDFE or uint32(0) == 0xCEFAEDFE or uint32be(0) == 0xCAFEBABE) and
        #rust >= 16 and for 8 i in (1..#rust) : (i < #rust and for any b in (0..9) : (uint32(@rust[i] + 7 + 4 * b) != uint32(@rust[i + 1] + 7 + 4 * b)))
}

private rule DCF_Runtime_Fuse   // 4+ Electron fuse sentinels (a real Electron binary has one)
{
    strings:
        $fuse = "dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"
    condition:
        filesize < 512MB and (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F or uint32(0) == 0xFEEDFACF or uint32(0) == 0xFEEDFACE or
         uint32(0) == 0xCFFAEDFE or uint32(0) == 0xCEFAEDFE or uint32be(0) == 0xCAFEBABE) and
        #fuse >= 4
}

private rule DCF_Runtime_Dart   // 8+ Dart snapshot headers (a real Flutter app has two)
{
    strings:
        $dart = { F5 F5 DC DC }
    condition:
        filesize < 512MB and (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F or uint32(0) == 0xFEEDFACF or uint32(0) == 0xFEEDFACE or
         uint32(0) == 0xCFFAEDFE or uint32(0) == 0xCEFAEDFE or uint32be(0) == 0xCAFEBABE) and
        #dart >= 8
}

private rule DCF_Runtime_Go   // Go build info
{
    strings:
        $go = { FF 20 47 6F 20 62 75 69 6C 64 69 6E 66 3A }
    condition:
        filesize < 512MB and (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F or uint32(0) == 0xFEEDFACF or uint32(0) == 0xFEEDFACE or
         uint32(0) == 0xCFFAEDFE or uint32(0) == 0xCEFAEDFE or uint32be(0) == 0xCAFEBABE) and
        $go
}

private rule DCF_Runtime_RustFlood   // on its own: 32+ changes of compiler between consecutive Rust paths
{
    strings:
        $rust = /\/rustc\/[0-9a-f]{40}\//
    condition:
        filesize < 512MB and (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F or uint32(0) == 0xFEEDFACF or uint32(0) == 0xFEEDFACE or
         uint32(0) == 0xCFFAEDFE or uint32(0) == 0xCEFAEDFE or uint32be(0) == 0xCAFEBABE) and
        #rust >= 32 and for 32 i in (1..#rust) : (i < #rust and for any b in (0..9) : (uint32(@rust[i] + 7 + 4 * b) != uint32(@rust[i + 1] + 7 + 4 * b)))
}

rule BLA_Structural_Multi_Runtime_Plant
{
    meta:
        description = "Native file carrying real-looking metadata from 2+ runtimes, or Rust paths from dozens of compilers (Rust from many compilers, Electron fuses, Dart snapshots, Go build info): BLA's parser-exhaustion plant, also when its labels are renamed. dechaff strip removes the stock trailer"
        date = "2026-12-01"
    condition:
        DCF_Runtime_RustFlood or
        (DCF_Runtime_Rust and DCF_Runtime_Fuse) or
        (DCF_Runtime_Rust and DCF_Runtime_Dart) or
        (DCF_Runtime_Rust and DCF_Runtime_Go) or
        (DCF_Runtime_Fuse and DCF_Runtime_Dart) or
        (DCF_Runtime_Fuse and DCF_Runtime_Go) or
        (DCF_Runtime_Dart and DCF_Runtime_Go)
}
