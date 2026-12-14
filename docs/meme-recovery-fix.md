# Python 3.12 recovery fixes

The `meme_load` entry from Discord Snack Simulator now verifies 14/14 scopes,
up from 8/14. Analysis extracts and compiles code for comparison; it does not
run the inspected application. Bytecode verification remains unchanged.

Four general recovery patterns were corrected:

- PEP 709 comprehension bindings follow SWAP's rotation, rather than reversing
  every saved binding. This matters with three or more saved names in a class.
- An enclosing try can span fragments separated by a deeper protected
  comprehension. Only completely covered gaps are joined.
- An except-body break must survive exception and iterator cleanup, including
  compiler-duplicated terminal continuations.
- Compound terminal while conditions can branch to several identical returns.
  Recognize these equivalent exits while retaining strict output verification.

Evidence is recorded in `validation/meme-exe-recovery.json`,
`validation/meme-focused-tests.log`, `validation/meme-suite.log`, and
`validation/meme-opcodes.json`. Four dedicated regression tests were added.
Other unsupported recovery patterns remain explicit; this result is specific
to the verified scopes and does not claim universal Python support.
