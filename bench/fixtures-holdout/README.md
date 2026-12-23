# Held-out cases

These cases are for evaluations, not for development. Do not look at how chennai does on them while you
write a prompt, set a limit or change how CWE families are matched, because a benchmark that was used for
tuning no longer measures anything. A case that was used that way belongs in `../corpus`, and a new one
should take its place here.

The format is that of `../corpus`. `cargo test` checks the shape of the cases without running chennai. For
an evaluation, pass `--corpus ./fixtures-holdout` to `chennai-bench run` and `chennai-bench score`, with a
results directory of its own.
