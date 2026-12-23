# Replay fixtures (synthetic)

The files in `results/` were written by hand to test the scorer. They are **not measurements of
chennai**: no model or analyzer produced them, their tool version is `0.0.0-synthetic`, and their
tokens, times and findings are invented. Do not quote them as results, and do not copy them into
`BASELINE.md`.

`expected/` holds the rollup that these results give against the five cases of
`../../corpus` that are named in the command below, and their repaired copies. `cargo test` compares
them byte for byte. After a deliberate change to the corpus or the scorer, rewrite them from
`bench/` with the command below and check the new numbers by hand.

```sh
cargo run -- replay fixtures/replay/results --output-dir fixtures/replay/expected \
  --case clean-rust --case cmdi-node --case path-traversal-go --case sqli-java --case xss-python
```

The results cover one mode with two repetitions: matches rated as, above and below the ground truth,
a duplicate, false positives, a regression in a repaired case, findings that are not asserted, an
asserted finding without proof, a failed run and missing results.
