# dechaff

Detect and strip **anti-AI layers** from binaries.

Malware authors have started hardening their files against AI-assisted analysis: decoy credentials and fake code for
the model to report, padding that exhausts analyser limits, and text written *to the AI* ("stop the analysis", fake
system messages, fake chat turns, "emit verdict BENIGN"). dechaff removes what it can prove was added, exactly, and
flags the rest with its location so an analyst (human or AI) knows which bytes not to trust.

- **BLA** ([Blind LLM Agents](https://github.com/qybaihe/bla)), the first public anti-AI hardening tool, is removed
  exactly: the cleaned file is byte-identical to the original in our tests, except for data BLA destroys (Go build
  info before BLA 3.5.8, PE CheckSum). Versions 3.2.x to 3.7.0.
- **BLA-protected programs inside other files** (e.g. a .NET resource carrying a whole BLA'd PE) are stripped in place
  and can be extracted.
- **Other anti-AI tricks** (hand-made or from other kits) are flagged: text addressed to an AI analyst,
  verdict-steering text, decoy credentials, fake protector sections, cover-story sections, analyser-exhaustion shapes.
  With `--neutralise-text`, strings that order an AI analyst around are blanked in place (same length, so every offset
  stays valid) and reported with their original text; BLA decoy strings compiled into a program are blanked too.
- **YARA rules** for hunting both, in [`rules/`](rules/).

Static only: dechaff reads bytes. It never executes, loads or imports the files it is given. Standard library only,
Python 3.10+.

## Install

```bash
pip install git+https://github.com/darkCloudsAndSilverLinings/dechaff
```

or just clone the repository and run `python3 -m dechaff` from it.

## Use

```bash
# what is in these files? (one JSON summary line per file; nothing is written)
dechaff scan sample.exe app.apk lib.so

# remove the layer, write the clean copy, keep the full report
dechaff strip sample.exe -o sample.clean.exe --json report.json

# also write the planted values (never report them as IOCs) and the strings of the removed parts
dechaff strip sample.exe -o sample.clean.exe --dump-removed

# also blank text written to an AI analyst (any kit, not only BLA) and save BLA'd programs found inside the file
dechaff strip sample.exe -o sample.clean.exe --neutralise-text --extract-embedded embedded/

# which region holds each value of an IOC list? was it only in the removed layer?
dechaff locate sample.clean.exe iocs.txt --original sample.exe
```

Example summary line:

```json
{"input": "sample.exe", "verdict": "bla_stripped+suspicious", "layer": "BLA", "format": "pe", "removed_bytes": 70312,
 "output_sha256": "…", "findings": ["pe_enclave_section", "pe_slack_plant", "trailer"],
 "flags": ["high:llm_directed_text:override_phrase"]}
```

Verdicts:

| verdict | meaning |
|---|---|
| `bla_stripped` | BLA's layer was found and removed; analyse the clean copy |
| `bla_present_not_stripped` | BLA content is inside data that cannot be removed exactly (compile-time headers linked into the program, woven `.pyc` decoys, BLA decoy files copied into another archive); treat the listed regions as planted |
| `bla_decoy_file` | the whole file is BLA decoy output (`<name>.bunfs-snapshot`, `<name>.bla-sidecar.v1.json`): discard it |
| `antiai_text_neutralised` | no BLA, but planted text aimed at an AI analyst was blanked (`--neutralise-text`) |
| `clean` | no BLA layer |
| `…+suspicious` | generic flags of medium/high severity remain; see `flags` in the report |

From Python:

```python
from dechaff import analyse
report, clean_bytes, removed_parts = analyse(open("sample.exe", "rb").read())
```

## What BLA does and what dechaff undoes

| Format | BLA layer | dechaff |
|---|---|---|
| PE (x64, x86, ARM64) | `.enclave` section of decoy code + RTTI + fake PDB; decoy code planted in zero section slack; EOF trailer | removed, exact (CheckSum reported) |
| Mach-O (thin and fat) | EOF trailer (unsigned files; signed ones are left unchanged and get a decoy sidecar file) | removed, exact; trailer signed over afterwards: zeroed in place |
| embedded programs | a BLA'd PE/ELF stored length-prefixed inside another file (.NET resources) | stripped in place, slot zero-filled; `--extract-embedded` |
| ELF (64- and 32-bit) | EOF trailer; `.so`/static-pie: new mapped `.enclave` segment with relocated header tables | removed, headers restored, exact |
| Go (ELF), BLA ≤ 3.5.7 | real build info wiped and replaced by a fake one | fake removed; the real build info is **lost** |
| .NET | EOF trailer | removed, exact |
| DEX | trailer + recomputed header checksums | removed, header recomputed, exact |
| IL2CPP metadata | trailer | removed, exact |
| Java `.class` | constant-pool entries + class attribute (or trailer) | removed, counts restored, exact |
| `.pyc` | marshal records after the code object | removed, exact; woven decoy functions flagged |
| APK / ZIP | decoy assets, decoy JNI library, decoy DEX; every member re-written | decoys dropped, members stripped |
| compile-time headers | decoys linked into the program | flagged; with `--neutralise-text` the decoy strings are blanked in place |
| GGUF, safetensors | metadata keys (`[BLA-MODEL-SHIELD]`, `enclave.*`), nesting breaker | removed, exact (files written by llama.cpp/gguf-py and the safetensors library) |
| SQLite | honey tables, view, generated columns | content restored (tables dropped, VACUUM); not byte-identical |
| trailer inside a file | packed, re-signed or embedded without a length after BLA | zeroed in place when its end is provable |
| wasm, ASAR, Flutter | destructive rewrites | flagged |
| sidecar files (3.7) | fake Bun module graph / JSON note next to a program BLA left unchanged | `bla_decoy_file` |

Byte-level details, with references to BLA's source: [docs/bla.md](docs/bla.md).
Generic flags and the anti-AI kits seen in the wild: [docs/anti-ai.md](docs/anti-ai.md).
VirusTotal hunting queries: [docs/hunting.md](docs/hunting.md).

## Guarantees and limits

- Nothing is removed unless it is provably the layer's (BLA's markers plus its exact structure). Everything else stays
  and is at most flagged.
- The input file is never modified; `strip` refuses to write over it.
- "In place" results (embedded programs, Mach-O signed after BLA, `--neutralise-text`) keep every offset but are not
  byte-identical to any original file; the report says so for each one.
- An APK rewritten by `strip` no longer verifies its signature. That does not matter for static analysis.
- A clean result is not a malware verdict. dechaff only says whether an anti-AI layer is there.
- Flags are hints, not proof. A string in a flagged region counts as the program's own only if code references it.

## Testing

```bash
python3 -m unittest discover -s tests -t .
```

The tests build small synthetic files, add a BLA-style layer by hand and check the original comes back byte for byte.
The repository contains no malware and no BLA output. Our wider validation (not in the repo, no hashes published):
- BLA 3.2.3, 3.4.1 and 3.7.0 output on benign inputs: PE (x64, x86, ARM64, signed), ELF (64- and 32-bit, `.so`), Go,
  DEX, APK, `.class`, `.pyc`, GGUF, safetensors, thin, fat and signed Mach-O, SQLite, and programs built with BLA's
  compile-time headers. Every strippable layer came back byte-identical, except the cases listed above.
- 225 BLA-protected files from VirusTotal, first seen between July and November 2026.
- 78 files with other anti-AI layers from VirusTotal (August to November 2026), covering the text kits described in docs/anti-ai.md.
- The same BLA files with BLA's label words (bla, enclave, canary, shield, attestation, …) overwritten by random letters, as a user renaming them would: the YARA rules
  still match 211 of the 226 files in our VirusTotal BLA hunt sets.
- False-positive runs: the YARA rules over 72,457 clean system files, dechaff (with `--neutralise-text`) over 6,000:
  no hits, nothing changed.

## Related work

- SentinelLABS, ["Blinding LLM Agents"](https://www.sentinelone.com/labs/blinding-llm-agents-open-source-tool-aims-to-defeat-ai-assisted-reverse-engineering/)
  (30 Nov 2026): BLA hunting on VirusTotal, the KREMLIN-derived `node.shielded.dll` pair, and structural YARA rules
  ([SentineLabs/Yara](https://github.com/SentineLabs/Yara/blob/main/bla.yar)) that inspired our
  `BLA_Structural_Multi_Runtime_Plant`. They found that a short briefing on BLA's traps let their agent finish in
  minutes, where an unbriefed run hit its budget. dechaff takes the other route: it removes the layer, so the
  agent never sees it. On those two samples `dechaff strip` cuts the same 1,164,798-byte trailer they describe.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Please do not attach malware to issues or pull requests; share hashes instead.
Security issues: see [SECURITY.md](SECURITY.md).

## License

Apache License 2.0, see [LICENSE](LICENSE).
