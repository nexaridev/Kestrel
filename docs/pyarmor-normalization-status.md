# Static PyArmor normalization: incomplete

This checkout does not contain a detect-to-normalize stage or a custom marshal reader: `pyc.load_code` delegates to CPython `marshal.loads`. The adapter is registered in the existing obfuscation inspection command only. It never emits decrypted PYC.

Implemented: bounded inspection of the supplied outer layout, literal wrapper extraction without execution, magic/version consistency checks, range validation, explicit partial/unsupported output, and native routing for supplied type 9. The layout is marked unverified. No unknown flag bits, runtime offsets, keys, or protection feature mappings were guessed. A missing encrypted-function inventory is null, not a false empty list.

Blocked: no local PyArmor environments, packages, runtimes or cached wheels. Network/install prohibited. The requested version/feature matrix cannot be generated from nothing. The generator accepts preinstalled isolated environments, records trial/pro generation failures and never runs protected output. It does not claim expired or device-bound samples are decrypted.

No verified locator is available for the RSA key, signature or 0x10E blob in each runtime version. A formula without runtime-specific locations does not identify those bytes. BCC/JIT mapping beyond supplied type 9 is unverified. The extra per-code marshal bytes cannot be handled by the current CPython marshal API. Cross-version opcode selection and opaque enter/leave IR are not implemented. The requested GCM finalize without an authentication tag is not an authenticated decoding path and is not implemented. No decryption success or valid PYC is claimed.

Version matrix: 8.0.0, 8.4.0, 8.6.0, 9.0.0, 9.3.0, each with default/mix-str/restrict/outer/bcc/jit: all NOT TESTED; missing offline toolchain. Synthetic header test vectors are explicitly separate from real-version acceptance fixtures.
