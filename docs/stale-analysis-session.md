# Changed inputs and cached analysis

A cached project was keyed by file path. Replacing/rebuilding that file kept the
same cache name, and project.read correctly rejected its stale SHA-256. Because
opening a file awaited inspection and session restore in one Promise.all, this
optional session failure was reported as Could not inspect file.

Automatic restore now archives a mismatching cache to a unique .stale-UUID.json
beside the original cache, starts an empty session and shows an informational
inspection note. Saved buffers/tabs for that input are cleared before fresh
recovery. Explicit project import and CLI read retain their strict hash checks.

Other cache errors are isolated from file inspection. They leave the cache
untouched and pause automatic analysis saving for that input, with an inspector
note. Analysis is still available. Failed file inspection remains an error.

Packaged regression tests cover changed bytes at the same path, archived edits,
strict CLI rejection of the old project, malformed cache preservation and fresh
file inspection. Apply/Deny persistence across restart also passed.

Evidence: validation/hash-session-test.log and hash-session-compare.log.
