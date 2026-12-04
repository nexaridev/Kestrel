Real trial corpus generated locally from fixture_source.py. Protected scripts and their runtimes are never executed during validation. Version-specific generator failures and complete generation logs are preserved in manifest.json; generation failure is never marked as normalization success.

8.4.0 and 9.3.0: CPython 3.12.4, default/restrict/outer fixtures normalize and match the original Counter.increment bytecode body after constant-pool index mapping. Opaque protection wrappers remain. Outer keys were generated with expiry 2020-01-01; static decoding does not run expiry/device checks. JIT fixtures are positively detected as native and rejected by the bytecode path. Trial mix-str/BCC generation fails out of license.

8.0.0: attempted under CPython 3.11.18 with core 1.0.15 and 1.0; upstream CLI/core errors prevent generation. 9.0.0 trial CLI crashes before generation. 8.6.0 is not available in the package index; resolution failure is recorded.

synthetic-*.bin are legacy negative header-parser vectors, NOT decryption proofs; their manifest entries have synthetic=true. All version-matrix cases are real generation attempts, synthetic=false. The complete matrix is not green.
