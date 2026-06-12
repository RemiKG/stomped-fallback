"""NTFS metadata parsers — the bounded-struct layer.

Each module wraps a court-vetted read-only tool (The Sleuth Kit, MFTECmd,
Volatility 3, bulk_extractor) and parses its raw output into small, typed
structures *before* anything reaches the model. The agent never drowns in a
3.8 GB `$UsnJrnl:$J` stream or a megabyte `istat` dump; it sees a handful of
fields with their provenance attached.
"""
