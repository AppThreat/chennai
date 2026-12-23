---
name: chennai-build-pipeline
description: "Reviews how a project is built and released for ways to take it over: CI workflows, unpinned actions and images, scripts that use untrusted input, token rights, caches, Dockerfiles and release steps. Use when the user asks about CI security, GitHub Actions, build integrity or release hardening. For auditing dependencies use the dep-scan plugin's depscan-supply-chain skill."
---

# Review the build and release pipeline

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/tools.md](../../reference/tools.md) lists the tools.

Most of this is configuration that the analyzers do not read, so say that the answer rests on reading.

1. List the pipeline files: workflows, reusable actions, Dockerfiles, build scripts, release scripts and package manifests with scripts. Read those that hold secrets or publish first.
2. For each job, write down who can start it, what code it runs, and what it holds. A weakness needs all three: an outsider starts it, their code or text is executed, and there is a secret or a writable token.
3. Look for these:
   - `pull_request_target` or `workflow_run` that checks out or runs the pull request's code
   - `${{ github.event... }}` text, such as a title or a branch name, inside a `run` step. Passing it through an environment variable and quoting it is the repair.
   - actions, images and tools named by a tag or branch and not by a digest or commit
   - a token with more rights than the job needs, or rights that are not stated
   - a cache or an artifact that an untrusted job writes and a release job reads
   - a self-hosted runner that builds outside contributions
   - downloads that are piped to a shell without a checksum
   - secrets passed as build arguments, or left in an image layer or a log
4. Follow the release from the tag to the registry: who can create the tag, whether the published files come from this build, and whether there is a signature or provenance that someone checks.
5. Look at leads from `evidence_query` with kind `package`.
6. Report the path of an attack from start to effect, and its smallest repair. An unpinned action from the same organisation is a hardening note, and not a finding of its own.

Do not start workflows or open pull requests to test an idea.
