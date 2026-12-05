# PStack — vendored agent skills

## What this is

PStack is Lauren Tan's ("poteto") agent skill stack. It turns a coding agent
into a rigorous engineering team: a `/poteto-mode` router picks a playbook
(bug fix, feature, investigation, code review, shipping, babysit, swarm,
overnight run, …) and runs the other skills as the steps need them. The goal
is less code, higher quality — "go fast by going deep first."

This directory holds the vendored skills so every coding agent working in
this repo (Codex, Claude, Muse) can access and use them.

## Source

- Port vendored here: **mdsmithaustin/pstack** — a CLI-agnostic community
  port of the upstream Cursor plugin, reworked to run in Claude Code, Codex,
  Hermes, and Grok Build. It is an independent community port, not affiliated
  with, maintained by, or endorsed by Poteto.
- Upstream: **cursor/plugins/pstack** by Lauren Tan.
- License: **MIT**, Copyright (c) 2026 Lauren Tan.
- Pinned port commit: `8e48105aba17c2c878fbbbb48e6135fc46d5e1fe`
  (2026-12-05, "fix(promises): keep Hermes transcripts that read outside the
  fixture (#670)").
- Date vendored: **2026-12-05**.

## Location

This directory (`.agents/skills/`) is the per-project shared skills
directory that Codex reads. The port's installer normally lands skills here
and links them into `.claude/skills/` and `.codex/skills/`. Those symlinks
were **not** created: GitHub snapshot push does not support symlinks. Agents
can read the skills directly from this directory.

Each skill is a directory containing a `SKILL.md` (for example,
`poteto-mode/SKILL.md`). Do not rename skill directories — agents discover
skills by folder name.

## Excluded files

One binary file from the port was excluded because GitHub snapshot push only
accepts UTF-8 files:

- `pr-recap/scripts/sketch/vendor/Excalifont-Regular.ttf` (TrueType font,
  used by the pr-recap sketch feature to draw diagrams). Sketch rendering
  that needs this font will fall back without it; everything else is intact.

All other vendored files (321) are UTF-8.

## How agents use it

- Start rigorous work with **`/poteto-mode`** and describe the task. It
  matches the task to a playbook, tracks progress, and loads the skills each
  step needs.
- Or open a single skill directly by folder name, for example
  `.agents/skills/poteto-mode/SKILL.md`.
- First-time setup per agent: run **`/setup-pstack`** (checks runtimes,
  sets the skill listing, asks for a reasoning budget and models). Only
  `python3` (3.9+) is required to continue past the setup check.

## How to update

Re-copy from the port and commit:

1. Clone or pull `mdsmithaustin/pstack` and note the new commit SHA.
2. Copy its `skills/` contents into this directory (excluding the
   `Excalifont-Regular.ttf` binary above), preserving the per-skill
   directory layout.
3. Update the pinned commit SHA and the vendored date in this README.
4. Commit the changed files.

Do not hand-edit the vendored skill files — changes belong upstream (or in a
fork of the port). If a skill is customised for this repo, record that in
this README.
