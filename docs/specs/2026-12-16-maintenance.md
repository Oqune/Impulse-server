# Maintenance scope, 16 December 2026

Owner requested a review, project cleanup and integration after checks.
Keep Wire v3, key formats, algorithms, message limits and release versions unchanged.
No release, tag movement, history rewrite or removal of unmerged work.

* Client: clear temporary KEM and AES key material even on exceptions.
  Check the actual provider identifiers and preserve legacy Dilithium3.
  Document the separate K-PKE calculation, retain license notices and remove
  unused local stubs after checking references.
* Server: make the default message store match the explicit constructor.
  A zero sync cursor must see the first record. Review redistribution notices.
* Test with provider round trips and failure paths, zero-cursor regression,
  Kotlin tests, Android build/lint, locked Rust tests, build and Clippy.
  Keep a blocked check visible. Merge only after successful gates.
