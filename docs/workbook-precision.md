# Excel workbook precision and classification

The default [coverage workbook](report-export-matrix.md) is aggregate-only.
It has Overview and Modules sheets; selecting that format does not export
observation values. A separate detail format can add a Hardware sheet only
when explicitly requested and eligible evidence is present.

## Select the detail format explicitly

Use a candidate that supports `coverage-hardware-xlsx`. The two directories
must already exist, be under your control, and be separate: never place the
export inside the source report bundle.

```text
emi review --report DIRECTORY --format coverage-hardware-xlsx --output EXISTING_LOCAL_DIRECTORY
```

A successful export creates a new private subdirectory with three files:
the workbook, an export `manifest.json`, and `checksums.sha256`. The detailed
format rejects a report without eligible hardware rows; it does not silently
produce an aggregate-only workbook. The aggregate `coverage-xlsx` format
remains available separately.

## What the Hardware sheet can contain

| Fixed measurement label | Unit |
| --- | --- |
| Installed physical memory | bytes |
| OS-usable physical memory | bytes |
| Available physical memory | bytes |

These are eligible module 03 observations, not guessed values. The workbook
does not infer memory use or explain differences between installed and
OS-usable capacity. Missing, ambiguous, or ineligible observations do not
become zero. The sheet does not export credentials, free text, identities,
file paths, or raw labels. It contains no formulas or external links.

Byte counts of up to 15 decimal digits are numeric cells. For example,
`999999999999999` remains numeric. Byte counts with 16–20 digits are stored
as exact decimal text, so both `1000000000000000` and
`18446744073709551615` retain their full digits. This accounts for
[Excel's 15-significant-digit numeric precision](https://support.microsoft.com/en-us/excel/keeping-leading-zeros-and-large-numbers).
A text cell may sort differently from a numeric cell. Do not convert an
exact text count to an Excel number if all digits must be preserved.

## Handling the export

Selecting a format changes what is displayed, not its sensitivity. Keep
the workbook and export metadata under the verified source classification,
including any access and sharing restrictions. Verify that the workbook
digest matches both its manifest and checksum file, as described in the
[export matrix](report-export-matrix.md). The checksum detects changes to
the saved workbook; it does not authenticate the publisher. A separately
saved or edited workbook is not the original verified export.

## Native Excel acceptance: manual checklist

Perform these checks on an actual exported `.xlsx` using a synthetic fixture
and a disposable candidate environment. Structural ZIP/XML and automated
fixture checks are useful, but they do not establish native Excel behavior.

1. Open both exports in desktop Excel. Confirm neither requires repair;
   the aggregate workbook shows only Overview and Modules, while the
   eligible detailed workbook also shows Hardware.
2. On Hardware, use the formula bar to confirm the full value of the
   16–20 digit text example and verify the ordinary example remains
   numeric. Do not force-convert the exact text to a number.
3. Compare the displayed classification with the source record, and
   check that sensitive fixture markers and raw report identifiers do not
   appear. Confirm the detailed command fails on a fixture with no eligible
   rows rather than emitting a different workbook.
4. Record the candidate SHA, workbook digest, Excel version, Windows
   version, and results separately from [automated release evidence](release-report-evidence.md).

This checklist does not record a completed native Excel acceptance run.
