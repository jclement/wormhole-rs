"""Regenerate src/core/wordlist_data.rs from upstream's _wordlist.py.

The PGP wordlist must match upstream byte for byte, so it is generated rather than typed.
Usage (from the repo root, with an upstream checkout):

    python3 tests/vectors/core_gen_wordlist.py /tmp/wh-upstream/src/wormhole/_wordlist.py \
        > src/core/wordlist_data.rs
"""
import ast
import sys

source = open(sys.argv[1]).read()
tree = ast.parse(source)
raw = None
for node in tree.body:
    if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", None) == "raw_words":
        raw = ast.literal_eval(node.value)
assert raw is not None and len(raw) == 256

rows = [raw["%02X" % i] for i in range(256)]
print("//! The PGP wordlist, generated from upstream `src/wormhole/_wordlist.py` by")
print("//! `tests/vectors/core_gen_wordlist.py`. Do not edit by hand: interop and tab completion")
print("//! depend on every word matching upstream exactly (including its capitalisation).")
print()
print("/// `(even, odd)` words for each byte value 0x00..=0xFF, in upstream's order. Upstream")
print("/// calls the first column \"even\" (two syllables) and the second \"odd\" (three).")
print("pub(super) const RAW_WORDS: [(&str, &str); 256] = [")
for even, odd in rows:
    print('    ("%s", "%s"),' % (even, odd))
print("];")
