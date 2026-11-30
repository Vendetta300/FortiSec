# AI Security FW Audit Agent — Operating Instructions

## Purpose

Audit multiple FortiGate firewalls in one run. The agent walks every city
subfolder under a root directory, detects which of the three input files are
present, runs the `fgt_audit.py` scanner against **whatever is available**,
writes a report named **Final** into that same city folder, and finally merges
every city's report into one consolidated `.docx` using the existing merge
skill.

**Any subset of inputs is a valid scan.** A city may provide the config only,
the FW policy only, the Security Posture only, any two of the three, or all
three. The scanner always runs as long as at least one of the three is present;
checks that need a missing input are reported as *"not assessed"* instead of
pass/fail. The agent must **notify, per city, which files were scanned and which
were missing** (see "Notify what was scanned and what was missing" below).

The scanner is offline and read-only: it never touches a device or the
network, and it never writes secrets into a report. It is pure Python 3.8+
standard library, so no `pip install` step is needed.

## Inputs the agent expects

```
<root>/
├── fgt_audit.py                 # the scanner (this repo)
├── Belgrade/                    # one subfolder per city (name is free-form)
│   ├── *.conf                   # 1. Config file          (FortiOS backup, plain text)
│   ├── *.json                   # 2. FW policy file        (policy list export, JSON)
│   └── *.json                   # 3. Security Posture file (Security Rating export, JSON)
├── Novi-Sad/
│   └── ...
└── ...
```

Each **city = one subfolder**. A city is scannable when it contains **at least
one** of the three input files below. A folder may hold one, two, or all three.
The config is plain text; the other two are JSON.

### How to identify each file in a city folder

Do not rely on exact file names — identify by extension and content signature.

1. **Config file** — the FortiOS configuration backup.
   - Extension `.conf`, **or**
   - the first non-empty, non-comment line starts with `#config-version=`.
   - If the file begins with `#FGBK` or contains NUL bytes it is an encrypted
     or binary backup: the scanner cannot read it. Treat the config as missing,
     flag the city, and continue with the other inputs.

2. **FW policy file** — the GUI policy list export (JSON).
   - A JSON array of objects, or an object with a `policies` / `Policy` /
     `results` key, where the item objects contain a **`Policy`** field
     (and usually `Interface Pair`, `Bytes`, `Action`).

3. **Security Posture file** — the Security Rating export (JSON).
   - A JSON array of objects, or an object with a `results` / `controls` key,
     where the item objects contain a **`Security Control`** field
     (and usually `Result`, `Score`, `Compliance`).

Both JSON files share the `.json` extension, so **open each `.json` and peek
at its keys** to decide which is the policy file and which is the posture file.
A `.json` that matches neither signature is not an input — ignore it (it may be
a previously generated `Final.json`).

## Per-city procedure

For every immediate subfolder of `<root>`:

1. **Discover and classify** the files using the rules above. Record which of
   the three roles were found and which were missing.

2. **Decide whether to scan.**
   - At least one of config / policy / posture present → **scan** with whatever
     is there. One file is enough.
   - If some are missing → still scan; the report will mark the dependent checks
     *"not assessed"*. Record the city as **partial** and note which inputs were
     missing.
   - Zero valid inputs (empty folder, or only previously generated `Final.*`
     outputs) → **skip** and log as "no inputs".
   - Never treat a previously generated `Final.html` / `Final.json` as an input.

3. **Run the scanner**, passing only the flags whose files were found, and
   writing the report into the same city folder with the base name `Final`:

   ```bash
   # all three present
   python3 <root>/fgt_audit.py \
       --config   "<city>/<config.conf>" \
       --policies "<city>/<policy.json>" \
       --rating   "<city>/<posture.json>" \
       --out      "<city>/Final"

   # example: only the config was uploaded
   python3 <root>/fgt_audit.py --config "<city>/<config.conf>" --out "<city>/Final"

   # example: only the Security Posture was uploaded
   python3 <root>/fgt_audit.py --rating "<city>/<posture.json>" --out "<city>/Final"
   ```

   - **Omit the flag for any file that is absent.** Do not pass an empty or
     placeholder path.
   - `--out "<city>/Final"` produces **`<city>/Final.html`** and
     **`<city>/Final.json`** in that city folder. Always pass the full path so
     the outputs land in the city folder, not the current directory.

4. **Read back what the scanner reported it used.** Do not recompute this — the
   tool states it in two places:
   - **stdout** prints a line like
     `Inputs scanned: config, Security Rating; not supplied: policy list`.
   - **`Final.json`** carries an `inputs` object
     (`{"config": "...", "policies": null, "rating": "..."}`) and the
     **`Final.html`** opens with a sentence
     `Files scanned: N input(s) of 3 possible inputs — ... Not provided: ...`.
   Capture the stdout line and/or read `Final.json → inputs` to know exactly
   what was scanned and what was missing for this city.

5. **Confirm success.** Exit code `0` and both `Final.html` and `Final.json`
   existing in the city folder means the city is done. A non-zero exit, a
   `Cannot read ...` message, or a missing output file means the city **failed**
   — log it and move on; do not abort the whole run for one bad city.

### Useful optional flags

- `--as-of YYYY-MM-DD` — audit date for lifecycle/expiry checks (default today).
  Pass a fixed date if every city should be judged against the same day.
- `--fortios-version X.Y.Z` — only when a city has no config but you still want
  version checks (e.g. policy-only or posture-only scans).
- `--format html,json` — default is both; keep both so the merge skill has the
  machine-readable JSON available.
- `--kb file.json` — override entries of the built-in knowledge base.
- `--list-checks` — print the check catalog (for reference, not per city).

## Notify what was scanned and what was missing

This is required, not optional. For **every city**, surface:

- **Which inputs were scanned** (config, FW policy, Security Posture), with the
  file name used for each.
- **Which inputs were missing**, and that the checks depending on them are
  *"not assessed"* in that city's report — the result is partial, not a pass.

Sources (prefer reading, not recomputing): the scanner's stdout
`Inputs scanned: ...` line, and `Final.json → inputs`. The same facts are
printed near the top of `Final.html` (`Files scanned: ...`).

Raise a clear notice when a city is **partial** (one or two inputs) so the
reader knows coverage is reduced. A city scanned from a single file is valid but
its report will be mostly *"not assessed"* for the sections it has no data for.

## After all cities: merge into one DOCX

Once every city folder has its `Final` report, invoke the **existing report
merge skill** to combine them into a single consolidated Word document.

- **Input to the skill:** the set of per-city `Final` reports, one per city.
  Pass them in a stable order (e.g. alphabetical by city) and make the city
  name available to the skill (it is the folder name) so each section in the
  docx is clearly labelled.
- **Carry the scanned/missing status into the merge.** For each city, pass which
  inputs were scanned and which were missing (from `Final.json → inputs`). The
  merge skill must **notify when a city is missing one or more input files** and
  label each city section in the docx with what was scanned (e.g.
  *"Belgrade — scanned: config, Security Posture; missing: FW policy"*).
- **Output:** one `.docx` at `<root>` — suggested name
  `FortiGate_FW_Audit_All_Cities_<YYYY-MM-DD>.docx`.
- **Scope:** include only cities that produced a report. List skipped and
  failed cities, and all partial cities with their missing files, in the run log
  and in a summary page of the docx.

> The merge skill already exists and is owned separately; these instructions
> say *when* and *with what* to invoke it, and that it must report missing
> inputs per city. The exact skill name, its input format (HTML vs JSON), and
> parameters are to be confirmed and may change — wire them up when the skill is
> finalized.

## Run summary to produce

At the end of the run, report:

- Cities scanned, each with **which inputs were scanned and which were missing**
  (config / FW policy / Security Posture) and the output paths.
- Cities that were **partial** (fewer than three inputs), called out explicitly.
- Cities **skipped** (no inputs) and **failed** (and why).
- The path to the consolidated `.docx`.

## Guardrails

- Read-only on the inputs. The only files the agent writes are `Final.html` /
  `Final.json` per city and the final merged `.docx`.
- Reports name accounts, addresses and policies (never passwords or keys).
  Treat every report and the merged docx as **confidential**.
- One failing city must not stop the batch; keep going and record it.
- A missing input is normal, not an error: scan with what is present and notify.
- Quote every path (city and file names may contain spaces).
