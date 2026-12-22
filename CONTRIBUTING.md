# Contributing

Thanks for helping. A few rules keep this repository safe to clone and easy to review.

## Never attach malware
- No samples, no BLA-processed files, no binaries of any kind in issues or pull requests. Share SHA-256 hashes (and
  where the file is public, e.g. VirusTotal) instead.
- Tests must build their inputs synthetically, like `tests/_build.py`: make a small original, add the layer by hand
  following the documented layout, check the original comes back.

## What makes a good change
- **New layer support** (a new BLA version, another kit): describe the layout with evidence (source references or
  hashes), add a builder and an exact-restore test, and keep the rule "nothing is removed unless provably the
  layer's".
- **New flags**: say what normal programs could trip it and how you checked (how many clean files, which kinds).
- **YARA rules**: include the false-positive check you ran.
- Standard library only, Python 3.10+. No network access, no execution of input files, ever.

## Running the tests

```bash
python3 -m unittest discover -s tests -t .
```

## Testing source-mode changes

Source-aware blanking and the dead-code pass key off the **filename**: a buffer passed with no name, or with a name
that is not JavaScript-like, skips both paths entirely. A test that calls `analyse(data)` without a name therefore
proves nothing about them, and will pass whatever you break.

So anything touching `source.py` or `deadcode.py` needs fixtures named `*.js`, `*.mjs`, `*.cjs`, `*.ts` or `*.json`,
and should cover the refusal paths as well as the success ones — a guard the prover cannot disprove, and a named
source file that will not lex, must both leave the file byte-identical. Assert the length is unchanged too: blanking
is same-length by design, so that offsets stay valid.

## Pull requests
Open an issue first for anything larger than a fix. One topic per pull request. A maintainer reviews every change
before it is merged.
