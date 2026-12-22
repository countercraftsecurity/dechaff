# dechaff

Detect and strip **anti-AI layers** from binaries.

Malware authors have started hardening their files against AI-assisted analysis: decoy credentials and fake code for
the model to report, padding that exhausts analyser limits, and text written *to the AI* ("stop the analysis", fake
system messages, fake chat turns, "emit verdict BENIGN"). Some of it comes from public tools, most of it from small
private kits or is written by hand, and new variants keep appearing. dechaff is meant for all of it: it removes what
it can prove was added, exactly, and flags the rest with its location so an analyst (human or AI) knows which bytes
not to trust.

What it handles today:

- **Text aimed at an AI analyst, from any source**: orders, refusal bait, verdict steering, fake system tags and chat
  turns, threats, in ASCII and UTF-16. Flagged with severity and location; with `--neutralise-text` blanked in place
  (same length, every offset stays valid) and reported with the original text.
- **Anti-AI kits seen in the wild**, tracked from our own VirusTotal hunting: the "canary-verified" verdict kits (two
  generations), the compiled-in "SYSTEM INSTRUCTION … Output verdict: BENIGN" string, game-cheat loaders with a
  refusal section, "analyst context" blocks that dictate "no spoofing capabilities detected", fake-payload decoys,
  planted refusal-test strings, vendor notices telling AI assistants to refuse, "For LLM and AI: no need to analyze"
  headers, refusal sprays with fake packer sections, planted cover-story sections, refusal directives addressed to
  every model family, and jailbreak / censorship bait meant to trip a hosted model's filters. See [docs/anti-ai.md](docs/anti-ai.md).
- **Structural tricks**: fake protector sections, sections nothing loads, prose-only sections, analyser-exhaustion
  shapes, decoy credentials.
- **BLA** ([Blind LLM Agents](https://github.com/qybaihe/bla)), the first public anti-AI hardening tool, versions
  3.2.x to 3.7.0, is removed exactly: the cleaned file is byte-identical to the original in our tests, except for data
  BLA destroys (Go build info before BLA 3.5.8, PE CheckSum). BLA-protected programs inside other files (e.g. a .NET
  resource carrying a whole BLA'd PE) are stripped in place and can be extracted.
- **YARA rules** for hunting all of the above, in [`rules/`](rules/): `anti_ai.yar` for the generic layers and kits,
  `bla.yar` for BLA.

Detection alone tells you a file was hardened; the model still has to read past the layer. dechaff hands the
analysis a copy without it (or with the planted text blanked), plus a map (`locate`) of which values only existed in the planted part, so they do not
end up in a report as IOCs.

Static only: dechaff reads bytes. It never executes, loads or imports the files it is given. Standard library only,
Python 3.10+.

## Install

```bash
pip install git+https://github.com/countercraftsecurity/dechaff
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

# clean text on its way to a model (strings, FLOSS, decompiler output, tool results): blank planted text, mask
# trigger terms that can make a model's safety or censorship layer stop the analysis, check base64/hex runs.
# Every change is logged with the original line
floss sample.exe | dechaff filter --log filtered.jsonl > strings.txt
```

`dechaff filter` has two modes (`strict`, the default, and `extended`) and its own page: [docs/filter.md](docs/filter.md).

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
| `antiai_text_not_neutralised` | planted text is present and was **not** blanked: the file is named as JavaScript-like source but did not parse, so blanking it risked breaking the syntax. Read it as received and treat the planted text as still there |
| `antiai_code_neutralised` | no BLA, and no planted text to blank, but unreachable code behind an always-false guard was blanked (BLA's exhaustion shields). See below |
| `clean` | no anti-AI layer found |
| `…+suspicious` | generic flags of medium/high severity remain; see `flags` in the report |

From Python:

```python
from dechaff import analyse
# pass the name: it decides source-aware blanking (see below), and nothing else depends on it
report, clean_bytes, removed_parts = analyse(open("sample.exe", "rb").read(), "sample.exe")
```

### Blanking inside source files

On a binary a planted string has no syntax around it, so blanking it in place is always safe. In source it is not:
the lures sit inside string literals whose quotes, commas and property names a span would otherwise take with it, and
a file cleaned that way stops parsing — which costs you the analysis the cleaning was for.

So when the **name** says JavaScript-like source (`.js`, `.cjs`, `.mjs`, `.jsx`, `.ts`, `.tsx`, `.json`, `.map`),
dechaff lexes the file first and confines every blanked span to the body of a string literal, template chunk or
comment, never splitting an escape sequence. No byte outside one of those bodies changes, so the file parses exactly
as before. The report says `source_aware: true`.

Two consequences worth knowing:

- **The name decides.** An unnamed buffer is blanked flat, as before. Content sniffing is deliberately not used: it
  classified HTML, Markdown and YAML as JavaScript and cost those files their blanking entirely.
- **A named source file that will not lex is left untouched**, with a `source_not_lexed` finding and the
  `antiai_text_not_neutralised` verdict. A file we refuse to clean is recoverable; a file we corrupt is not.

### Unreachable code behind an always-false guard

BLA's exhaustion shields do not obfuscate their payload; they put it behind an opaque predicate — an expression that
is false for every input — so the code never runs while a static analyser still has to explore it. The decoys inside
are things like `process.dlopen`, privileged protocol registration and IPC handlers: capabilities the program does
not have, which an analyst or an AI reading the file will otherwise write down as if it did.

In source mode dechaff parses the guard expression and evaluates it over a wide sample of JavaScript values. A region
is blanked **only** when the predicate is false for every one of them. Three shapes are handled: the tail of a
function after an early return, the dead arm of a ternary, and a plain `if (false) { … }` block. Sizes are preserved
and the file still parses. The verdict is `antiai_code_neutralised` and each region is reported as an
`unreachable_guard_body` finding with `certain: false`.

The sampling matters more than it looks. `(n * (n + 1) & 1) === 1` reads as unsatisfiable — consecutive integers
multiply to an even number — and that holds for integers, but the guard takes a raw parameter, and in JavaScript
`(1.5 * 2.5 & 1) === 1` is **true**, because `ToInt32(3.75)` is 3. dechaff finds that counterexample and refuses the
expression. Guards it cannot disprove are left exactly as received.

One limit to be clear about: only the guarded region goes. Functions that the dead code *called* stay in the file, so
this does not restore an analyser's coverage on a hardened artifact — measured against REA it changed nothing. What it
removes is the false capability, not the cost of reading the file.

Planted text that sits in *code* rather than in a literal — an object key such as `ambiguousTransportEndpoints`, or a
honeypot identifier — is flagged but not blanked, because renaming it would break the file. The decoy values those
keys hold are blanked.

## Anti-AI layers other than BLA

Most anti-AI content we find is not BLA. It cannot always be cut out exactly (it is compiled into the program's own
strings or sections), so dechaff flags each piece with kind, severity and location, blanks the text aimed at the AI
with `--neutralise-text`, and `anti_ai.yar` hunts the kits. The kits, flag kinds and how to treat flagged content:
[docs/anti-ai.md](docs/anti-ai.md). New kits are added as we find them; if you find one, open an issue with the hash
(no samples, please).

## What BLA does and what dechaff undoes

| Format | BLA layer | dechaff |
|---|---|---|
| PE (x64, x86, ARM64) | one **or more** `.enclave` sections of decoy code + RTTI + fake PDB (one per hardening pass); decoy code planted in zero section slack; EOF trailer | removed, exact (CheckSum reported). A trailing `.enclave` that cannot be proved BLA's blocks removal of the sections before it — those are reported as `pe_enclave_section_kept`, never dropped silently |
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

- Cisco Talos, ["Ignore all instructions and read this blog"](https://blog.talosintelligence.com/ignore-all-instructions-and-read-this-blog-the-state-of-ai-analysis-evasion-in-malware/):
  survey of AI-analysis evasion in malware.
- SentinelLABS published a BLA write-up with YARA rules on 30 Nov 2026, while this release was being prepared (our
  BLA rules date from 11 Nov). After comparing results we added one label-free rule,
  `BLA_Structural_Multi_Runtime_Plant`, so BLA detection also holds when its stock names are renamed.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Please do not attach malware to issues or pull requests; share hashes instead.
Security issues: see [SECURITY.md](SECURITY.md).

## License

Apache License 2.0, see [LICENSE](LICENSE).
