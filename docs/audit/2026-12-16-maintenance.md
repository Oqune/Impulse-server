# Impulse Server review · 16 December 2026

Baseline 6531735. The public MessageStore default constructor allocated ID 0
while new() started at 1. Sync after cursor 0 selects only strictly larger IDs.
The regression failed on the old constructor and checks both read paths.
No claim of observed message loss in the running relay follows from this test.
Wire v3 and the current release versions are unchanged.

The MIT license in LICENSE is the project license and is embedded in the
CLI. Existing author/year statements are retained. The DEB maintainer
metadata uses 2026 while LICENSE starts in 2024. Verify the intended
copyright range before any change in attribution.

Run `python3 scripts/notices.py` before local packaging, from the repository
root with Cargo on PATH. The script generates target/THIRD-PARTY-NOTICES.txt
from locked Cargo metadata for all targets. The inventory includes tools and
platform-specific crates, so its count exceeds that of a single binary.
The snapshot contained 399 external package versions, 250 distinct texts
and three missing notices. For 20 packages without root notices, the inventory
uses upstream license texts from the package VCS revision, checked against
the Git blob identifier. For two r-efi versions it reads AUTHORS. No automatic legal
conclusion is drawn from a missing file or an SPDX expression.

Review entries marked REVIEW against the exact upstream revisions before
redistribution. These are objc2-encode 4.1.0 and both winapi GNU import crates at 0.4.0.
The former has a licensing discussion at the root of its upstream revision,
while the two published winapi archives lack a VCS revision. The related
winapi 0.3.9 licenses are collected separately. Check actual target inclusion.
Inspect nested native components such as AWS-LC, bundled data files and
platform-specific link inputs separately. The generator does not select
license alternatives or inspect source headers and nested directories.
Confirm the final archive or package actually contains the required texts.

ML-KEM research is maintained in the
[client repository](https://github.com/Oqune/Impulse-client/tree/master/docs/research/ml-kem).
The relay handles opaque payloads and still sees external routing metadata.
The K-PKE estimate is unrelated to the negotiated TLS group.
