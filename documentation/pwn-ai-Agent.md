# `pwn-ai` - The Autonomous Agent

`pwn-ai` is a natural-language front end to everything in `PWN::`. You describe
the goal; the agent plans a sequence of tool calls (`pwn_eval`, `shell`,
`memory_*`, `skill_*`, `mistakes_*`, `reward_*`, `curriculum_*`, `extro_*`,
`agent_*`, ...), executes them against the live process, observes the results,
and checks completion against the original request and available host evidence.
Unspecified tool writes go to `~/.pwn/workspaces/runtime`. A path outside that
directory is allowed only when the original request names it. See
[Operability](Operability.md).
Learning records failures and corrections; it cannot guarantee nonrecurrence.

## Two ways to run it

### Local operator workspace

The curses console exposes these local views through the command menu:

* `/sessions` (or `/sessions picker`) opens a searchable picker. Type to filter
  titles or stable IDs, use Up/Down to select, Enter to inspect local activity,
  held activity lease, summary provenance, referenced-by paths and any recorded
  unfinished goal, then `r` to resume that exact ID. Duplicate titles are never
  guessed. Tab refreshes while preserving the selected ID. Esc restores the draft.
* `/readiness` previews the configured four-role routes, credential **presence**
  (never credential values), local required tool paths, workspace and limits.
  `w` toggles optional Git-worktree execution, `+`/`-` sets 1–10 repair rounds,
  `t` cycles the bounded per-check timeout and `r` cycles the per-role timeout.
  These console-lifetime options
  feed the next mission without modifying the objective or encrypted config.
  Navigation never logs in, installs dependencies or calls a provider. Readiness
  is not a connectivity test; task-specific dependencies are not inferred.
* `/evidence` lists retained mission records and current console mission snapshots.
  Enter inspects the original requirements, candidate revision, artifacts,
  executed checks, observations, blockers and recorded outcome. Tab reloads
  persisted records. A canceled mission retains its evidence. On a worktree
  result, `d` opens the checksum-verified changed/deleted-file patch; `a` then
  requires typing `APPLY <tested-revision>`. The backend rechecks source,
  candidate, patch and tested revision before applying; it never stages or commits.
  `x` requests removal of an owned checkout after typing `DISCARD <revision>`
  (or its displayed ownership token before a candidate exists). A changed checkout
  is refused with recovery guidance; patch and evidence are retained.
  Running phase checkpoints are atomically persisted before publication, including
  actual check records, uncovered requirements and repair reasons.
  Worktrees isolate edits, **not** arbitrary code execution or network access.
* `/sessions list [offset] [limit]` is a page, not a retention limit. The
  envelope reports `returned`, visible `total`, `physical_sessions`,
  `filtered_sessions`, `has_previous` and `has_more`, plus a disjoint root-entry
  `storage` breakdown. Filtered transcripts remain physically retained and explicitly
  resumable. Neither pagination nor layout migration deletes summarized sessions.
* Offline housekeeping migration is separate from ordinary cleanup. After deploying
  matching source and stopping **all** launchers, workers and cron schedulers, run
  from the checkout:

  ```ruby
  require 'pwn'
  require './lib/pwn/ai/sessions/cleanup'
  PWN::AI::Sessions::Cleanup.reorganize # metadata-only plan; no changes
  PWN::AI::Sessions::Cleanup.reorganize(dry_run: false, writers_stopped: true)
  PWN::AI::Sessions::Cleanup.run(dry_run: true) # inspect remaining retention categories
  # Only after reviewing the ledger and approving cleanup:
  PWN::AI::Sessions::Cleanup.run(dry_run: false)
  ```

  Launch Ruby with `bundle exec ruby -Ilib` so this uses matching source, not an
  older installed gem. `writers_stopped` is an operator assertion, not a way to
  bypass held leases or unknown legacy owners. Backups and prepared/committed
  ledgers live in private `~/.pwn/session_cleanup_archive` directories. The layout
  migration moves unreferenced metadata and lease inodes under `sessions/support`;
  new trace support also uses that layout. Existing trace paths and dependency-backed
  metadata stay at their exact locations to preserve evidence anchors and are
  reported in `retained_support`. Canonical transcripts stay at the root. Abandoned numeric-PID transcript temp
  files are removed only after exact recoverable backups in this offline operation.
  Held own-process capability markers stay in place; other active owners block.
  Readers accept legacy and compact paths, including partially completed moves.
  Do not restart old binaries after applying the layout. Unknown files, mesh
  mappings and request checkpoints remain untouched. Complete policy trajectories
  are self-contained training provenance, not transcript-retention edges; incomplete
  legacy trajectories and other unresolved evidence consumers still retain sources.
* Historical IDs are not automatically transcript dependencies. The shared index
  validates self-contained Mistakes records (error/fix/counters), Memory reflection
  values, Extrospection drift observations and Curriculum practice results before
  treating their session IDs as provenance. These stores are not rewritten or
  deleted by this classification. Incomplete records still pin their identified
  source; malformed containers remain diagnostics. No summary or training label
  is invented. Mistakes' previous-turn readers and Memory's session-turn reader
  operate on the caller's current session, not historical occurrence IDs.
  Curriculum's practice log is an audit log, not a replay/evaluation queue.
* Actual Learning transcript consumers retain full redacted, content-addressed
  evidence through the existing migration before transcript deletion. Sessions.load,
  Curriculum.offline_judge discovery and Reward PRM copy-on-write annotation use
  the verified evidence; source hashes and complete source equality are checked
  before releasing a live transcript. Overlapping provenance records no longer
  prevent that preservation/re-index/deletion transaction.
* Swarm `personas.json` is different: `Swarm.ask` calls `persona_session`, which
  reuses its ID and acquires a writable-session lease for `Loop.run`. `retire`
  removes an agents.yml registration, not that association; an explicit persona
  or later respawn can reuse it. There is no persisted association-completed or
  retired-session marker. Neither old mtime, an absent registry name nor a
  completed bus message proves a map obsolete. Such mappings remain protected,
  even with a Learning snapshot, because a read-only training artifact is not a
  writable continuation. Cleanup does not silently archive them or impose a cap.
* `/sessions cleanup` runs the same maintenance operation as bundled cron:
  validate, preserve supported learning evidence, remediate attributable invalid
  records with recoverable backups, re-index, and remove eligible inactive sessions.
  `/sessions cleanup --dry-run` previews without changing evidence or deleting
  sessions. Inspect the exact IDs, paths, fingerprints, retention reasons and
  uncertainty. `a`, then Enter confirms only the displayed candidate set.
  Newly discovered or changed records are excluded. Apply rechecks activity,
  references and source bytes under locks, backs up candidate bytes, and reports
  actual deletions and skipped records. No deletion happens during preview.
* `/learning inbox` lists learning outcomes and retained skill proposals.
  Enter inspects the exact procedure, source fields and fingerprints; `e` inspects
  retained execution evidence. `a` approves, `x` rejects and `u` rolls back, each
  requiring Enter confirmation. For skills, approval appends the proposed procedure
  to an existing non-generated skill; rollback restores its backup only if the
  approved file is unchanged. Source changes, absent or failing independent proof,
  conflicted outcomes, generated skills and legacy proposals without procedure
  payload remain blocked. Creation of a new skill is not enabled by this approval
  API. Outcome decisions remain audit records, never fabricated training labels.
  SkillReview evidence references use `learning_id` and `learning_sha256` for an
  immutable learning row with retained full-session evidence and passing host
  Verification checks. A model's `fixture_passed` assertion alone is insufficient,
  including in `auto-safe` mode. No provider is called during review.
* `/guide` is a short dismissible guide. Its numbered examples insert editable
  draft text without executing it; existing drafts are retained. `x` records
  dismissal in a private local preference marker; Esc closes without writing it.

All these overlays support scrollback with PgUp/PgDn/Home/End and preserve the
mission draft. Requested cancellation and pause are not reported as completion:
pause becomes observed only at a coordinator boundary. Local list/readiness scans
run on a coalesced event worker; stale results cannot replace a newly opened view.
Ordinary curses and legacy steerable requests and missions share canonical-workspace
admission locks; a second writer receives
an actionable busy error. Other applications and unupgraded clients do not honor
these advisory locks.

For Ruby callers, `PWN::AI::Agent::Swarm.solve(request: objective, workspace: root,
worktree: true, rounds: 3, verification_timeout: 60, role_timeout: 300)` uses the
same mission backend. Timeouts are 1–600 seconds; rounds are 1–10. Worktree mode
requires a clean Git root (including ignored and untracked files). It does not
stage, commit or automatically apply the candidate. Preserve `request` verbatim;
options are separate from the objective.

```text
# 1. Interactive curses console (inside the pwn REPL)
pwn[CURRENT_VERSION]:001 >>> pwn-ai
# Or launch directly from the shell:
pwn-ai
```

The interactive default is a single-owner curses screen: a provider/model
and session header, scrollable typed timeline (OPERATOR, TASK, TOOL, RESULT,
ASSISTANT and WARNING), a persistent multiline composer, and an operational
sidebar at 100 columns or wider. Narrower screens give the timeline the full width.
At 100 columns × 26 rows or larger, the header may carve out a bordered retro-game
colored Unicode-block animation on the left: falling tetrominoes with line clears,
a connected snake eating food and growing, Pac-Man with a blue maze, pellets,
yellow mouth sprite and colored ghosts, or Asteroids with a filled cyan ship,
red thrust, white rocks, yellow shots and expanding collision fragments.
Ctrl+T/Ctrl+X cycles MISSION CONTROL → SESSION → the visible game pane.
While the game is active, Ctrl+G cycles Tetris → Snake → Pac-Man → Asteroids → Galaga → Frogger;
outside game focus Ctrl+G retains its swarm alias, and Ctrl+S opens swarm.
Enter/Esc returns to the unchanged mission draft. Modals and cancellation retain
priority; games never read input or render on a separate thread.
Pac-Man starts on an arrow, moves every 0.3 seconds and buffers the latest turn
until a corridor permits it. Walls stop movement. Eat every pellet to advance
the level; large yellow power pellets turn ghosts blue for seven seconds.
Ghosts chase through corridors, flee while frightened and return home when eaten.
Contact with a normal ghost ends the round, followed by a brief flash and a fresh
arrow-ready start. Small mazes use one ghost; larger mazes use three.
Maze walls are generated from a seeded spanning tree with extra loops, not a
fixed grid with shuffled pellets. Every pellet remains reachable, and each round
consumes fresh random geometry. Pac-Man and ghosts each occupy one terminal cell,
including in the smallest eight-cell console pane. The maze fills the available
interior with internal walls and connected corridors instead of sacrificing routes
for enlarged sprites. Directional mouth and ghost glyphs retain compact hints;
individual eyes and scalloped feet cannot be resolved at this size.
Galaga uses arrows to move and Space to shoot. Destroy formations and diving
enemies, dodge hostile shots, and clear the formation to advance a wave. A hit
shows an expanding explosion, then an input-ready restart. The cyan player ship is
a filled upward-pointing delta with a nose, spine and wings on a 2x4 Braille-dot
raster; movement and collision coordinates remain unchanged.
Frogger uses arrows to hop: avoid moving traffic, ride moving logs across water,
and enter each empty goal. Water, traffic, occupied goals and riding off the edge
cause a short death/recovery animation. Filling all goals advances the level.
Both games begin on input, fill small and large panes, and run automatic demos
when inactive. Their footer hints appear only while the game pane is focused.
Pac-Man, Galaga and Frogger demos advance one caller-owned simulation frame per
UI tick rather than building a full replay on a cold resize or session change.
The deterministic random-access `mini_cells` replay API remains available to
other callers; its first large-canvas call can take longer than cached frames.
Snake uses arrows; Tetris uses Left/Right, Down and Space to rotate; Asteroids
uses Left/Right to turn, Up/Down for thrust/reverse and Space to fire. Asteroids
wraps at the edges and shots split rocks. Inactive games run seeded automatic demos.
Pong is no longer selectable; the explicit `name: :pong` Banner APIs remain
compatible with existing callers.
Its framed width in terminal cells equals the complete header's height in rows;
the interior canvas is `(header height - 2)` cells on each side. This is a
cell-square, not a pixel-square—terminal glyph cells are usually taller than wide.
The animation pane has no wordmark; its former label row belongs to gameplay.
The main `pwn-ai` header title and full-screen static banners are unchanged.
Falling blocks fill the entire interior, including the
bottom two quadrants. Each logical block occupies one horizontal half-cell from
spawn through landing and locking. This deliberately replaces independent
quarter-cell blocks: a terminal cell has only a foreground and background, so
two piece colors plus empty black cannot be represented faithfully in four
quadrants. Two horizontal halves always fit that limit, retaining each piece's
color, holes and silhouette instead of recoloring neighbors when they touch.
The board remains full-width; only its horizontal logical resolution changes.
Completed rows intentionally flash white before collapsing; game-over and replay
resets also use white holds/wipes. Ordinary locking never changes color or shape.
Colored falling blocks, Pac-Man, Galaga and Frogger support interiors up to 64 cells; the other artwork retains
its 16-cell limit. Above the applicable limit, art is centered and padded rather
than clipped or stretched.
At startup the pane shows the centered WhiteRabbit miniature; games activate
only after the pane first receives focus. After that, one
`PWN::Banner.mini_names` animation is randomly
selected for the session and retained across redraws, model changes and resize;
changing the active session selects again. Frames advance at the banner API's
`mini_frame_seconds(name:)` cadence (0.05 seconds for Asteroids/Galaga, 0.1 for
blocks/Snake/Pac-Man/Frogger) using monotonic time in the existing render loop—no extra animation
thread, input reader or provider call. This is decoration, not progress or
telemetry. The frame keeps the existing border/title theme roles. Artwork comes
from `PWN::Banner.mini_cells(branding: false)` with dedicated foreground/background curses pairs,
not ANSI output or theme overrides. `NO_COLOR` and terminals with too few color
pairs retain occupied geometry in monochrome (two differently colored occupied
halves become a full block, not a half-block with its background lost). The `mini_frame` ASCII API
retains its 60-frame, 0.1-second loops for other callers. Both miniature APIs
default to their legacy branding; `branding: false` reclaims the label row and
leaves undersized fallback panes blank. Colored replays contain
1800 frames (90 seconds for Asteroids, 180 for blocks/snake/Pac-Man), use a local
per-session seed, and share a bounded six-replay cache. Settings
wrap in the right-hand region without losing their label colors. A bounded,
nonrecursive layout pass grows the header and square together. If the terminal
is narrow/short, or that reduced width would clip any setting, the decoration
disappears and settings reclaim the full width.

Accepted `/model` selections (including reasoning effort), session switches and
command-driven setting/theme changes repaint on the event loop without another
keypress. Header wrapping and square geometry follow the current values, even
when a model string is edited in place. Cancelling model selection leaves the
configuration unchanged.

Timestamped entries (`%Y-%m-%d %H:%M:%S%z`), measured request elapsed
time, completed-tool/event counts, and the last observed tool provide operational
context. There are no estimated progress bars. Running
status reflects the request's actual model/tool boundary. Borders are black; the OPERATOR
label, warnings, and the mission prompt are red. Pane titles (`pwn-ai vN`, `SESSION`,
`OPERATIONS`, `MISSION`) use `title`, which defaults to red and is separate from
`border`. The operator's request text is
white. The header grows to show all wrapped settings without shortening or
replacing their text. Only when the terminal cannot fit the full header plus
a one-row timeline, composer and footer does it limit the visible rows; its
title then points to Ctrl+O (or `/status`) for the complete scrollable settings.
State remains visible at every supported size. Header setting labels use the
same `category` color as OPERATIONS labels, including across wrapped lines;
their values retain the `header` color in both the header and details view.
Use PgUp/PgDn, arrows or Home/End there; Esc or Ctrl+O restores the unchanged
draft. The short sidebar prioritizes elapsed time, tools, tokens, cost and last
tool; Ctrl+O exposes the remaining details even without a sidebar.
Assistant text is white, tasks green, tools and notices cyan, and results yellow.
Operations category labels are yellow. Those colors are the default
`runtime.repl.aiconsole.theme` in `~/.pwn/pwn.yaml`
(`PWN::Config::Env.dig(:runtime, :repl, :aiconsole, :theme)`). Named curses
colors (`black`, `red`, `green`, `yellow`, `blue`, `magenta`, `cyan`, `white`)
may replace any role; an unknown name keeps that role's default. `NO_COLOR=1`
keeps labels and Unicode borders without color; `TERM=dumb` or non-TTY input/output
uses the existing line interface and explicitly reports the fallback.

| Default color | Theme roles |
| --- | --- |
| black | `border` |
| red | `title`, `operator`, `warning`, `prompt`, `selection` |
| white | `request`, `assistant`, `value`, `composer`, `header`, `footer` |
| green | `task` |
| cyan | `tool`, `notice` |
| yellow | `result`, `category`, `status` |

Fresh configurations and missing roles use these defaults. Existing configured
colors are preserved by runtime resolution and migration/backfill. The vault
namespace rewrite (schema steps 20-22, `PWN::Config::Mgmt.align_namespaces!`)
moves a legacy `ai.tui.theme` mapping to `runtime.repl.aiconsole.theme`; step 23
adds the `pwn-mesh` and `pwn-asm` defaults beside it (`runtime.repl.mesh.theme`,
`runtime.repl.asm.theme`) and step 24 adds the mesh `local` / `peer` sender
colors. `pwn setup --migrate --fix` applies them.

| Key or command | Action |
| --- | --- |
| Enter | Submit the mission |
| Shift+Enter, or trailing `\\` + Enter | Insert a newline. Terminals that cannot distinguish Shift+Enter need `tmux set -s extended-keys on` or the backslash fallback. |
| Up/Down | In MISSION CONTROL, move the completion highlight while the Command menu is visible (wrapping at either end). Otherwise recall requests from `~/.pwn/pwn_history`, including prior runs; Down past the newest restores the draft and cursor. In SESSION, move one transcript row. Esc closes the menu to resume history recall. |
| Home/End | In MISSION CONTROL, move the composer cursor to the start or end of the line. In SESSION, jump to the top of the transcript or back to the live bottom. |
| Ctrl+T | Toggle the active pane between SESSION and MISSION CONTROL. Ctrl+X still toggles. The active title is reversed and marked `active`. Typing or Enter returns to MISSION CONTROL; Enter does not submit while SESSION is active. |
| Ctrl+S or Ctrl+G or `/swarm` | Open the draft-preserving swarm workspace; `/swarm dashboard` also opens it. Ctrl+S still saves inside the system-role editor. |
| Ctrl+P / Ctrl+N | Alternative completion selection keys. In MISSION CONTROL they recall history when no menu is visible. In SESSION they scroll one row. Tab still accepts the highlight. |
| Tab | Accept the highlighted as-you-type parameter |
| Ctrl+O or `/status` | Inspect full status/settings, including overflowing header text; Esc or Ctrl+O closes |
| Ctrl+L | Clear only the Session pane, including while a request runs; preserve stored conversation, token totals, and draft |
| Ctrl+R | Incremental reverse search of request history from `~/.pwn/pwn_history`; repeat for an older match, Enter accepts into the draft without sending, Esc cancels and restores the draft/cursor |
| `/clear` | Clear the session pane only; stored conversation and token totals remain |
| `/verbose [on|off]` | Toggle compact or full tool/notice output |
| `/` + Enter or `/menu` | Open the slash menu |
| PgUp/PgDn | Scroll the timeline; new output does not pull a scrolled viewport to the bottom |
| `/model`, `/sessions resume ID` | Show model settings / change the next request's model or session while idle |
| `/system-role` | Open the active engine's multiline SYSTEM ROLE CONTENT editor while idle; Ctrl+S saves, Esc cancels |
| `/vault edit [key ...]` | Privately edit encrypted configuration or one nested mapping scope; Ctrl+S saves, Esc/Ctrl+C cancels |
| `/steer INSTRUCTION` | Redirect the active request at a safe boundary |
| `/input TEXT` | Send one line to an ordinary tool stdin prompt; not retained in input recall |
| Ctrl+C | Cancel the active request cooperatively, or clear an idle draft |
| `back`, `/back`, Ctrl+D | Leave the console; if busy, cancel and wait for safe completion first |

Request recall shares Pry's existing `~/.pwn/pwn_history` (append-only plain-text
lines), not a separate console history file or only the current transcript.
Requests are saved through Pry's history owner with its normal duplicate and
save/ignore settings. Multiline input uses Pry's existing line-oriented format.
Search and Up/Down never write history; `/input` tool responses are excluded from
both persistence and recall. Ctrl+L never deletes history or resets token totals.

### System role editor

Choose `/system-role` from the root slash menu (or type it and press Enter).
The **SYSTEM ROLE CONTENT** pane is prefilled with the active engine's exact
text. Enter/Shift+Enter inserts a newline; arrows move the cursor, Home/End
move to the beginning/end of the text, Backspace/Delete edit, and Ctrl+U clears.
**Ctrl+S Save** explicitly accepts the whole text, including an empty value;
**Esc Cancel** or Ctrl+C discards edits. Ctrl+D exits without saving. The editor
owns its keys: Ctrl+R, Ctrl+G, Ctrl+O and Ctrl+L do not activate underlying
history search, swarm, status or clear. The mission buffer and cursor are retained.

Save merges only `ai.providers.<active engine>.system_role_content` into the encrypted
`~/.pwn/pwn.yaml` (or configured vault path), preserving other engines and settings.
It uses the existing decryptor and settings persistence path, encrypting a private
temporary merge before replacing the vault. A failure leaves the previous vault
and live role unchanged and keeps the editor open with **Not saved**; there is
no silent session-only fallback. On success, the header and next request use
the new role immediately, and a new session loads it from the vault. Request or
swarm activity blocks role changes. No schema migration is required. The legacy
non-curses interface reports that this editor requires an interactive terminal.

### Private vault editor

`/vault edit` opens the complete **PRIVATE YAML** document; `/vault edit ai
providers anthropic` opens that nested mapping, and `/vault edit ai providers
anthropic model` opens a scalar. Tokens identify one nested key path, never filenames or multiple
disjoint scopes. The target and decryptor are the same `driver_opts.pwn_env_path`
and `driver_opts.pwn_dec_path` used by `pwn-vault`, defaulting to
`~/.pwn/pwn.yaml` and its existing legacy `.decryptor` sidecar. Hardware-backed
[YubiKey vaults](YubiKey-Vaults.md) are detected without requiring a sidecar.
Unknown paths are rejected; edit the parent mapping
to add a new key. Arrays are edited as a whole, not by numeric path indices.
Existing non-null types must be retained; an existing null may remain null or
be replaced by a YAML value. The root must retain an `ai` mapping, a supported
`ai.active`, and that engine's `ai.providers.<engine>` mapping (a legacy
`ai.<engine>` mapping is still accepted until migration folds it). Mapping keys
may be added or removed within
the selected scope. Duplicate keys, aliases, object tags and multiple documents
are rejected. Nesting is limited to 100 mappings/sequences, including the merged
full document and decryptor parsing, before recursive YAML conversion. Invalid
input leaves the encrypted file intact. YAML formatting/comments are normalized on save.

Enter inserts a newline, arrows move, Home/End move to the document ends and
Ctrl+U clears. **Ctrl+S** explicitly saves encrypted; **Esc/Ctrl+C** discards
changes, and Ctrl+D leaves without saving. Save errors remain redacted inside
the modal so the text can be corrected. No editor contents enter SESSION,
history, completion suggestions, logs or provider requests. Completion suggests
only shipped schema key names, never reads/decrypts the vault, and never offers
configuration values; existing custom keys can be typed explicitly.

Plaintext is decrypted/edited in memory. Only encrypted bytes enter the private
temporary file, which is atomically renamed over the vault using its existing
backend: legacy AES-256-CBC key/IV or a fresh authenticated YubiKey envelope.
The device is never provisioned and the legacy decryptor is not regenerated.
Save re-reads the current document, preserves changes outside the selected scope,
and refuses a changed selected scope (the whole document for unscoped edits).
Editor instances serialize saves with a directory lock; a final ciphertext check
also detects intervening changes from other writers. Configuration is updated
locally without running authentication or `Config::Mgmt.refresh_env`. Editing is
blocked while a request/swarm is active. The legacy non-curses interface explains
that an interactive curses console is required and makes no changes.

### Bounded nested data

JSON-bound tool results, schema copies/normalization, MCP arguments, Swarm key
conversion and persistence redaction reject cyclic or over-deep containers with
`JSON::NestingError`, using the serializer's 100-container default. Credential
collection for result redaction walks the environment by identity without Ruby
recursion, so repeated or cyclic mappings do not prevent credential replacement.
Redaction validates even sensitive-field containers before inspecting them;
invalid input fails closed rather than returning a raw value. Valid shared
branches remain independent output copies and inputs are not modified.

Local XML ingestion preflights element depth (maximum 100) before recursive
REXML XPath/formatting, and rejects excessive nesting with `ArgumentError`
before database or embedding work. These bounds cover the named preprocessing
paths, not arbitrary Ruby/plugin callbacks or all possible VM stack failures.

### Model and reasoning selection

`/model` (also `show` or `status`) displays the current selection. Existing
`/model list`, `/model list llms`, `/model <engine> [model]` and `/model <model>`
forms are unchanged. Submitting a supported model opens a **REASONING EFFORT**
list: Up/Down (or j/k) selects, Enter accepts, Esc/Ctrl+C cancels both changes
and restores the submitted draft. The current effort is preselected when valid;
otherwise the catalog default or the existing medium default is used when
supported. The header updates after acceptance. The legacy interactive line
interface asks the same question (Enter accepts the default; q/Esc cancels).
Noninteractive callers use the valid current/default effort without reading stdin.

OpenAI options come from the model catalog's `supported_reasoning_levels` and
`default_reasoning_level`; catalog discovery happens once on submission, never
while typing. When metadata is absent, explicit documented GPT-5, GPT-5.1/5.2/
5.4/5.5 and GPT-6 Astra API contracts provide fallback options. Astra never offers
`none`. Grok 3 Mini and Grok 4.5/4.6/4.7 use their documented effort levels.
Anthropic prompts for documented effort models and sends `output_config.effort`
with adaptive thinking. Gemini 3 and Gemini 4 prompt for `thinkingLevel`; Gemini
2.5 stays on its thinking budget and is not an effort menu. Ollama and Open WebUI
prompt only when `/api/show` (or the proxied `ollama/api/show`) publishes named
`thinking.values`. Boolean on/off thinking is not an effort list. Unknown models
without that metadata do not offer a list.

Acceptance merges `ai.active`, the selected engine's `model` and its existing
`reasoning_effort` field into the encrypted vault; other settings are retained.
Missing decryptor files leave changes session-only. Schema 10 backfills a missing
`reasoning_effort` key for Anthropic, Gemini, Ollama, and Open WebUI without
replacing an existing value. Capability references: [OpenAI model pages](https://developers.openai.com/api/docs/models),
[xAI reasoning](https://docs.x.ai/developers/model-capabilities/text/reasoning),
[Anthropic effort](https://platform.claude.com/docs/en/build-with-claude/effort),
[Gemini thinking](https://ai.google.dev/gemini-api/docs/generate-content/thinking),
[Ollama thinking](https://docs.ollama.com/capabilities/thinking).

Settings and new requests are rejected while a request is running, rather than
mutating its context concurrently. Network-capable local commands (`/mcp`,
`/cron run`, `/model`) also run off the event thread so `/input` and
exit remain responsive. `/steer` applies to model requests, not these local
commands; cancellation waits until a local command returns.
At less than 48 columns or 14 rows, a compact
resize notice replaces the panes; cancellation and exit remain available. The
screen is repainted after a resize. Request history persists through Pry in
`~/.pwn/pwn_history`. The timeline retains the most recent 2,000 events;
each displayed event is clipped at 16 KiB with a notice pointing at the request
log, which `/debug` and `/trace` write without any length cap: whole requests,
prompts, tool arguments and results, redacted but never shortened.
Scrollback stays pinned while new output arrives and shows a new-event count.
The opaque command menu highlights selection even with color disabled. At tiny
sizes hidden submissions are blocked and the draft is preserved until resize.
Slash parameters complete after spaces as well as during typing; Up/Down or Ctrl+P/Ctrl+N
can reach every command, not just the visible menu page. `PWN::` completion lists
constants without loading each candidate's dependencies, and paths complete
outside the usual `/tmp` and `/home` roots too. Tab replaces the token at the
cursor without removing subsequent text. Completion does not fetch provider catalogs.

Describe a concrete outcome in the composer, for example:

```text
Use NmapIt to sweep 10.0.0.0/24, then TransparentBrowser via Burp on hosts
with 443 open, active-scan, and give me a Reports::SAST summary.
```

```bash
# 2. Headless one-shot (CI-friendly)
$ pwn --ai "run bin/pwn_sast against ./src and push findings to DefectDojo"
```

## Swarm workspace

Write a mission in MISSION CONTROL, then press **Ctrl+G**. Nothing runs just
because the workspace opens, an agent is selected, or you navigate. The roster
shows each persona's role, engine and model (including inherited/default values).
It uses the existing Swarm registry and backend, not another agent runtime.

| Workspace key | Action |
|---|---|
| Tab | Switch roster / session-owned jobs |
| j / k | Move the highlighted agent or job; outside this overlay, Up/Down select an open Command menu or recall request history |
| Space | Toggle an agent in the selected set |
| a | Prepare the current mission draft for the highlighted agent |
| b | Prepare a broadcast to the explicitly selected agents |
| d | Prepare a debate among at least two selected agents, in selection order |
| Enter | Open full agent/job details, or execute a displayed confirmation |
| s | On a job, compose a separate steering instruction; Enter reviews, Enter again sends |
| c | On a job, review cancellation; Enter confirms |
| n | Add a swarm-local persona: name, role, then confirm; no provider call |
| r | Refresh the local roster; no remote model catalog lookup |
| PgUp/PgDn, Home/End | Scroll full metadata, results, errors and confirmation text |
| Esc | Abort a prompt/confirmation, leave details, or return to the mission |
| Ctrl+G | Close the workspace immediately, leaving the mission draft and cursor unchanged |

Every action is explicit: inspect the action, targets and text before pressing
Enter on its confirmation. The original draft is never cleared or overwritten
by a swarm action. A new agent inherits routing defaults; use
`/swarm spawn NAME ROLE --engine ENGINE --model MODEL --toolsets a,b` for overrides.
An empty roster offers `n`; an empty jobs tab explains how to launch a mission.

Job details retain observed state, reply/error and the last completed tool for
this console's lifetime. Result text is redacted for display. Broadcasts visit
selected personas sequentially in one owned job; debates pass the previous
speaker's reply into the next turn (one round by default). Separate jobs can
run concurrently, up to eight active jobs. The workspace does not claim a
percentage complete or infer success from time elapsed.

Steering and cancellation affect only the selected owned job. Finished jobs
cannot be steered or revived by cancellation. In the main console Ctrl+C
cancels its active request and owned swarm jobs; Ctrl+D cancels and waits before
leaving. Below the minimum terminal size, hidden actions are blocked but Ctrl+C
and Ctrl+D still work. A running tool finishes cooperatively: neither rollback
nor remote provider billing cancellation is promised. Swarm jobs should use
noninteractive tools; their individual stdin prompts are not multiplexed.

Typed `/swarm agents|mission|status|create|use|spawn|retire|dm|broadcast|debate|tail|steer|pause|resume|cancel`
commands remain available, including parameter completion. These are direct
operator commands and do not add the workspace's extra confirmation step.
`/swarm status JOB` includes retained outcomes. Jobs shown here belong to this
console, not a cross-process durable scheduler.

## Steering a running request

In the interactive native-tool REPL, type a complete line while the agent is
busy:

```text
/steer Stop writing the report. Summarize the evidence already collected instead.
```

This is a **local terminal command**, not Ruby, a model tool, or text appended
to Pry's busy input buffer. `/help` and TAB include `/steer`. An empty command
prints usage; at an idle prompt it reports that there is no active request.

* During the protected model call, a scoped cancellation signal stops the
  local wait and discards the obsolete response. This does not promise that the
  provider stops remote computation or billing. Setup/planning helpers outside
  that window finish before the next cooperative checkpoint.
* During a tool, the notice says **wait until the current tool finishes;
  already-started work is not undone**. No exception is injected into tool
  code. Remaining calls in the obsolete batch are marked not executed, with
  paired tool-result messages, before restarting the loop.
* Instructions are processed FIFO, only in this request/session. Completed
  conversation and tool evidence stay available. The latest explicit user
  instruction takes precedence over conflicting earlier instructions; tool
  output cannot submit steering.
* Steering is additive by default: original obligations and authored verification
  checks remain. Explicit `replace:` changes scope; CLI objective replacement uses
  `--replace-session` with `--approve-replacement` and a new contract. Previously
  completed work is retained, not undone. See [Harness Evaluation](Harness-Evaluation.md#request-lifetime-integration-boundary).

In curses, **only the main event thread draws and reads terminal keys**. One
request-owned worker runs the real `Loop.run`, inheriting PWN request thread
locals, and sends output through an event queue. The existing Steering model
window/checkpoints are reused without starting its canonical stdin reader.
Ordinary tool stdin is a forwarding pipe: explicitly use `/input TEXT`, never
send a bare line that could be mistaken for a new request. Each request gets a
fresh pipe, and cancellation closes it so waiting prompts receive EOF. Ruby
stdout/stderr and the debug tee are captured for the console lifetime, sanitized,
and restored on exit; spinner control sequences are not displayed as notices.
Trace logging remains available, but **ENTER-to-step is disabled** so it cannot
compete for input. Task/tool/result/final rows remain mirrored into request logs.

`Ctrl+C` stops a model wait or requests cancellation at the next tool boundary.
It never asynchronously raises into a side-effecting tool. `back` and Ctrl+D do
the same and keep the UI alive in a closing state until the owned request ends.
The console joins its own worker; it does not kill unrelated threads. A tool
that ignores EOF and has no timeout can delay exit until it finishes. Already
launched durable jobs have their own lifecycle; cancellation does not undo them.

Fullscreen/raw-terminal tools, programs opening `/dev/tty` directly, and code
writing directly to OS terminal descriptors (rather than captured Ruby output
or a tool's returned result) are not supported inside curses. Run those outside
the agent. Stdin temporarily reports non-TTY. Do not expect local cancellation
to stop remote provider computation or billing.

The non-TTY/dumb-terminal legacy line interface retains its foreground Loop and
single canonical steering reader: there, non-command lines are forwarded to
ordinary stdin prompts, and EOF ends the reader. Both paths restore the input
descriptor, its flags, terminal mode and output on cleanup. Restart the REPL
after upgrading these files.

## Anatomy of a turn

1. **PromptBuilder** assembles the system prompt: your request + **engine-budgeted
 blocks** - MEMORY (relevance-ranked via `PWN::AI::Memory::Index` when a local embedding
 model is reachable) · SKILLS · **TASK SKILLS** (the SKILL.md files under
 `~/.pwn/skills` that `PWN::AI::Agent::SkillLoader` ranks for *this* request —
 operator/domain procedures and `pwn/` module cards, budgeted per engine,
 `ai.agent.skill_rag`; the names land on the mission row as `skills_loaded`) ·
 LEARNING (outcomes sharing the request's words first) · **KNOWN MISTAKES / KNOWN FIXES** ·
 **PROGRESS** (in the message history, not the system prompt: `PWN::AI::Agent::Progress`
 keeps the host-owned ledger of this request's dispatches; the model sees it as a message
 appended at the tail of the transcript whenever what decides the next step changed
 (checklist, next step, unmet clauses, finding drafts, reports, its own `progress_note`
 entries) and in full inside every CONTEXT SUMMARY — never re-inserted near the top on
 each hop, which would change the prompt prefix. It names every open finding draft and
 the exact `finding_record` call that completes it, and
 it also answers a page-by-page `artifact_read` that has run past `PAGE_RUN_LIMIT` pages with a
 `PAGING_LOOP` redirect. The ledger is mission state for any protocol, not only HTTP:
 remote hosts reached over `ssh`/`scp`/`rsync` and the like, files deployed onto them,
 processes started or stopped (local or on the remote host, `sudo` noted), plus the
 model's own account written through the core tool `progress_note` — a strategy,
 milestones (counted only when their evidence names an effect the ledger recorded,
 otherwise shown as a claim), facts and blockers — and environment facts the host states
 once at the start (writable workspace, shell, default deadline) or promotes from a
 failure line met twice. It is persisted after every call under `~/.pwn/progress/<session>.json`;
 a run that ends without a final after doing work returns and saves a `[pwn-ai] HANDOFF`
 (work done, where it left things, how to resume) instead of a bare exception, and the
 next `continue` restores the strategy, facts and blockers from it. Forty tool calls
 without a new host, file, process, milestone or fact draw one `[pwn-ai] REVIEW`
 notice asking for the strategy through `progress_note`) ·
 **MISSION PRIORS** (act/recon requests only: what host-verified completions of
 requests like this one cost, used and loaded, from the mission ledger; advisory, never a
 goal) · TOOL EFFECTIVENESS (**per-engine**) · **POLICY** (live Q / REINFORCE snapshot,
 advisory only) · **EXTROSPECTION** (live host fp + drift + fresh observations
 including `:rf` now-playing and `:web` DOM watches) · RECENT TURNS. `PromptBuilder.budget`
 shrinks each block for local engines so a small model spends its attention on the
 task, not the harness. **PromptCache** then splits that prompt: the static head
 (role, ENVIRONMENT, SKILLS index) is marked cacheable for the provider; every
 dynamic block from MEMORY onward stays uncached so a turn-local write is never
 baked into the cached prefix (`ai.agent.prompt_cache`, default true; no-op on
 Ollama / Open WebUI).
 **Transcript** (`PWN::AI::Agent::Transcript`) owns the conversation after that: the
 message Array is append-only — between two compactions nothing above the newest message
 is inserted, removed or rewritten, so a local engine's KV cache and the hosted prefix
 caches serve every hop and a hop costs the tokens that are new, not the whole prompt.
 Before each hop it projects the next prompt from the provider's last token count plus
 what was appended since (`Result.budget`); when that reaches `Result.budget_tokens`
 (window − output reserve, 85%) — or the provider reported an overflowing hop — it
 compacts once: the oldest span is replaced by ONE `[pwn-ai] CONTEXT SUMMARY` message the
 model writes itself in a tool-less side hop (constraints, what was done with exact paths
 and values, findings and evidence, what failed, open items and next step; deterministic
 fold when the engine cannot), the PROGRESS block is appended to it, and the newest groups
 (30% of the free window, cut only on an assistant-call/tool-result boundary) stay verbatim.
 The span itself is written to `~/.pwn/artifacts/transcripts/<session>/compaction-<n>.jsonl`
 first and named in the summary, so `artifact_grep` can still reach it. Tool results are
 sized to the window, not to a count of retained pairs: `Result.evidence_limit` keeps a
 quarter of the free window inline per result (4–64 KB, `ai.agent.artifact_max_tokens`
 overrides), a longer result is saved whole and arrives with its head, tail, line count and
 handle, and `artifact_read` honours a requested `length` up to `Result.page_length`.
 Each `provider hop` line in the request log carries the provider's own numbers —
 `prompt_tokens`, `output_tokens`, `cached_tokens` (hosted prompt caches), `prefill_s`,
 `decode_s` and `prefill_tok_s` (Ollama) — so prefix reuse is measured, not assumed; a
 `context compacted:` line records every compaction with its reason, counts, method and
 archive path. `ai.agent.history_keep_tool_pairs` and `compact_history!` remain only for
 the emergency shrink after a provider blip or a 401/403 that judged the whole payload.
2. **Loop** checks the incoming message against `Mistakes::CORRECTION_RX` - if
 it reads like *"no, that's wrong"* the previous outcome is flipped to
 `success:false`, fingerprinted, **and recorded as a `(prompt, rejected,
 chosen)` DPO preference pair** in `~/.pwn/preferences.jsonl`.
3. **Registry** hands Loop the tool schemas. Normal Loop requests core-only
 schemas (with request-relevant MCP exposure) **plus the domain pins of every
 work class the request wording matches** (`Registry.domain_classes` →
 `DOMAIN_PINS`: pentest, re, fuzzing, exploitation, reporting — engagement,
 recon/nmap/nuclei/http, finding_record, verify, chain_score, finding_report,
 binary_triage, decompile, fuzz_campaign, ...; local engines get the lean
 `DOMAIN_PINS_LEAN` spine); explicit broader callers can use
 `CORE_TOOLS` + top-K keyword-relevant when
 `ai.agent.tool_router` is on (default on for `ollama` / `openwebui`). TOOL USE
 names only the domain tools actually offered and the offensive CLIs present
 on the host (`HOST TOOLCHAIN`). Rank
 can include a Q-advantage term from `Policy` after a pair has been visited
 at least twice, plus `ai.agent.tool_preference` as a smaller tie-break.
 Planning still owns the task list. *(local)* `Learning.exemplars_for` splices a compressed
 prior-success trace as few-shot. *(opt-in, `ai.agent.plan_first: true`)* `plan_first`
 spends one full-context hop before the first dispatch on a numbered tool plan
 (optionally red-teamed by `Curriculum.red_team_plan`); the reply feeds the TUI
 task outline (`TASKS:` ahead of `CALLS:`) and a p(success) prediction and never
 reaches the model, whose only goal stays the original request. Off, the task
 list comes from the cheap decomposition call instead. A reply whose action
 arrived as display text instead of
 native `tool_calls` is bounced once ("re-issue as native tool_calls") before
 the turn may end on it.
4. **Goal row and TASK rows** (if `ai.agent.task_summary` is on, default true):
 `TaskSummarizer.emit_plan!` prints the Goal row once on submit: the request
 as written, the `Progress` checklist (the completion contract judged against
 the world - deliverable on disk, findings recorded, request hosts probed),
 and the step list when one exists (the steps you numbered, or the `TASKS:`
 the planning hop wrote). No planner call is made for it. Every later
 `name='task'` row is `Progress.task_line`, rendered from the host-owned
 ledger right before the TOOL rows it describes: `k/n done - <open clauses>
 - now: <what the batch does>` (hosts, files and patterns in English, never
 argv or credentials; the model's first THINKING sentence leads `now:` when
 one arrived). A row prints only when a clause flipped, the kind of activity
 changed, a harness decision redirected the model (`redirected: SCOPE_DENY:
 ...`), or the request ended (`finished after N tool calls (...)`); paging
 the same file is one row. Clauses flip only on world events - never on
 tool counts or words in a tool result - and TASK never steers the model.
 `Loop.task_summary_about_to!` is the sole TASK entry path; the row and
 each THINKING row are mirrored into the request log in full.
5. Loop opens a **Policy** episode (`begin_episode`) so live Q / REINFORCE can
 advise rank on this turn, then dispatches the messages to the active engine's
 client (`PWN::AI::Providers::OpenAI` · `Grok` · `Ollama` · `OpenWebUI` ·
 `Anthropic` · `Gemini`, selected by `ai.active`). Each provider round trip is one
 mission *hop*. See [AI integration](AI-Integration.md) for the clients.
6. Provider replies with `tool_calls` → **Dispatch** executes each one via the
 [Registry](Agent-Tool-Registry.md). `RequestRuntime#dispatch_reads` runs up to
 8 read-like calls of the same assistant turn concurrently; `Dispatch.scheduling`
 decides which tools are exclusive barriers (unknown tools and `shell` always are)
 and which share a resource, so writes never overlap reads of the same thing.
 **ToolGuard** runs first on `shell` and
 `pwn_eval`: it maps common wrong keys (`value`/`cmd`) onto the schema, drops
 placeholder payloads (`...`, `{...}`), refuses bash-only syntax unless
 `ai.agent.shell_bash` is on. **Metrics** records
 `duration/success/engine` (via `Reward.semantic_ok` - `grep` exit 1 ≠
 failure); **Policy.observe_step** records the hygiene reward for that tool. Dispatch is *tolerant* - Levenshtein-repairs near-miss tool names
 and cleans up almost-JSON args, fingerprinting every repair into
 **Mistakes**. Any *failure* is fingerprinted (`count++`, cross-session) and
 the tool result gets an inline `correction_hint`
 (`seen N×, sig=..., KNOWN FIX: ...`) so the very next iteration
 self-corrects. If the persistent count ≥ 3, `guard_repeated_failure`
 interrupts with an explicit *change-approach* instruction (optionally
 forking a `Curriculum.counterfactual` A/B branch). *(local)* once in-turn
 failures ≥ `ESCALATE_AFTER_FAILS`, `Loop.escalate` asks the
 `ai.agent.escalation_persona` Swarm persona for a 3-line frontier hint and
 injects it as a synthetic tool result. On-demand sense tools
 (`extro_verify` / `extro_watch` / `extro_rf_tune` / `extro_osint` /
 `extro_serial` / `extro_telecomm` / `extro_packet` / `extro_vision` /
 `extro_voice` / `extro_intel`) fire here when the question needs the
 outside world; a `:refuted` verify is itself recorded as a Mistakes
 `assumption` fingerprint.
7. Results are appended to the message list; go to 5.
8. A reply with no tool calls is a **candidate final**, not completion evidence.
 `may_finalize?` is an evidence decision: `completion_unmet` world-checks the
 request against artifacts and tool results, RequestRuntime, artifact readback
 and any host-authored `Verification` contract must permit finalization; failed
 or incomplete work remains distinct. `Learning::Reward.resolve_outcome` is the
 sole outcome decision: host `Verification` checks decide pass/fail, judge scores
 are diagnostic, and the heuristic fallback judge is capped at 0.70 so an
 unverified success never outranks a verified one. With
 `defer_introspect` on (default), the user-visible reply returns first and
 `Learning::Learning.auto_introspect` runs on a background thread. Specs and cron stay
 inline. Then *(local)*
 `fact_check_local_final` auto-`extro_verify`s every CVE / version-shaped
 claim in the answer; **`Learning::Reward.judge`** scores (request, final) with a cheap LLM ORM →
 `{score, verdict, rationale, source}` (heuristic overlap only if the engine is unavailable); **`Policy.finish`** applies that judge score as
 a resolved outcome; only independently linked actions receive positive training credit; **`Learning::Reward.prm`** back-labels each transcript
 step with `step_reward:+1/0/-1`; failed goals are optionally HER-relabeled
 by `Learning::Curriculum.hindsight`; `Learning::Reflect.on` writes durable lessons via
 `ai.reflect_engine` (teacher-student - a frontier engine may author the
 lesson a local engine reads); `Learning::Reward.sentinel` warns when success_rate ≠
 judge_mean ≠ (1 - user_correction_rate); when `auto_extrospect` is also on,
 `Extrospection.auto_extrospect` runs (`AUTO_SECTIONS = host/repo/env` only -
 never toolchain/rf/web, never launches Burp/ZAP/msf/gqrx). Transcript is
 flushed to `~/.pwn/sessions/`.

![Self-improvement loop](diagrams/pwn-ai-feedback-learning-loop.svg)

After the reply, `Learning::Learning.auto_introspect` calls `rsi_tick`. That tick reads ESR (`verified_exploit_tools / vulnerable_tools`) and ASR (`successful_attacks / total_attack_attempts`) from `Metrics`. A lower ESR than the previous snapshot becomes a lesson tagged `rsi`. Scanner output does not feed those rates. `Findings.verify` does, and only when the stored PoC's transcript contains the impact string. The same tick then checks the mission efficiency trend described next.

### Mission efficiency ledger

Every top-level MISSION CONTROL request is one *mission*. `Loop.run` calls
`Metrics.mission_begin!` on entry, counts provider hops, tool dispatches and
reported tokens while the request runs, and on return `Metrics.mission_close!`
appends one JSON row through `Metrics.record_mission(request:, request_class:,
intent:, engine:, elapsed:, hops:, tool_calls:, tokens:, tools:, status:,
success:, session_id:)` to `~/.pwn/logs/mission_metrics.jsonl`. Nested loops
(critic forks, Swarm personas, escalation hints) do not write their own row;
their hops and tool calls are added to the parent mission's counters. `success`
is `true` only for a host-verified `complete` outcome, `nil` when cancelled and
`false` otherwise; the request text is truncated to 200 characters and the tool
list to 64 names. The *request class* is the request intent plus the two
toolsets `Registry.rank` puts first for the request text (for example
`act/pwn+terminal`), so only missions like this one are compared.

| Reader | What it does |
|---|---|
| `Metrics.mission_trend(request_class:, window: 6)` | Compares the newest `window` missions of the class with the window before it: medians of elapsed seconds, provider hops, tool calls and tokens, plus the host-verified completion rate. A dimension regresses when the newest median is more than 25% worse; completion regresses when the rate drops by 0.15 or more. Both windows need at least 4 rows; cancelled missions are not compared. |
| `Metrics.mission_priors(request_class:, limit: 3)` | Returns the `MISSION PRIORS` text: how many host-verified completions exist, their median hops / tool calls / seconds, the tools the cheapest completions used most, and the tool with the lowest completion rate in that class (listed only when below 0.5). Returns `''` until 3 completed missions exist. |
| `PromptBuilder` | Injects that block, dynamic and uncached, only into act/recon prompts (`ai.agent.mission_priors`, default true). It is evidence about cost, never a plan; the original request stays the only goal. |
| `Learning::Learning.rsi_tick` | After ESR, reads `mission_trend` for the current request class. A regression writes the outcome `RSI mission efficiency regressed` (`success: false`, tags `rsi`, `efficiency` and the regressed dimensions) to `~/.pwn/learning.jsonl`, so nightly `Curriculum.practice` replays it like any other failed outcome. |
| `Metrics.scoreboard[:missions]` | Newest 20 non-cancelled missions across classes (completion rate, median elapsed / hops / tool calls) for the METRICS block and `HEALTH` line. |

Both flags are read through `Loop.agent_flag`: `ai.agent.mission_ledger: false`
stops recording, `ai.agent.mission_priors: false` stops the prompt block. Neither
adds a vault key; the ledger file is plain JSONL with no credentials in it. The
end-to-end walk of one request and the assessment behind this ledger are in
[MISSION CONTROL autonomy](Mission-Control-Autonomy.md).

## What the agent can call

16 toolsets · **152 tools** - full table at
[Agent Tool Registry](Agent-Tool-Registry.md).

The two that matter most:

| Tool | Reach |
|---|---|
| `pwn_eval` | Ruby over the PWN namespace, subject to runtime permissions, confirmation and configured sandbox policy; strict/permissive sandbox paths use isolated workers |
| `shell` | OS commands subject to runtime permissions, confirmation and sandbox policy. Runs through `PWN::AI::Agent::ToolGuard` first (placeholder, schema, bash-only syntax). |

Everything else (memory, skills, learning, **mistakes**, **reward**,
**curriculum**, **policy**, extrospection, cron, swarm, sessions, metrics) is a
convenience wrapper the model can discover from the schema alone.

## Delegating to other agents

`agent_ask`, `agent_debate`, `agent_broadcast` spin up **sub-agents** (each a
full `Loop.run` under a persona overlay) that share a JSONL bus. See
[Swarm](Swarm.md).


## Task summaries (long autonomous turns)

The SESSION pane couples TASK to the evidence stream. `PWN::AI::Agent::Progress`
owns one ledger per request (tools, hosts, pages, writes, findings, gaps) and
renders every TASK row from it; `PWN::AI::Agent::TaskSummarizer` owns the Goal
row and the English plan the Policy scores. Nothing advances a plan index from
tool counts or result words, so a TASK row can never say "write the report"
while the TOOL rows page a dump file.

| Surface | When | Content |
|---|---|---|
| `TaskSummarizer.emit_plan!` | User submit | **Full** request + `Progress.checklist` (`open:`/`done:` clauses) + the steps you numbered or the planning hop's `TASKS:` |
| `Progress.task_line(tools:)` | Before each tool batch | `k/n done - <open clauses> - now: HTTP requests to 127.0.0.1, read dump.txt page 3/5` (English, grouped `×n`, no argv/credentials) |
| `Progress.note_thinking!` | Model thinking arrived | Its first sentence leads the next `now:` once; the full text is the THINKING row |
| `Progress.task_line(decision:)` | SCOPE_DENY · ROE_DENY · FINDING_INCOMPLETE · PAGING_LOOP · REPORT_EMPTY · checkpoint · COMPLETE | `redirected: <harness reason>` in the harness's own words; one row per distinct reason. `COMPLETE` is `Progress.finish_steer!` asking for the final answer once every clause is satisfied |
| `Progress.task_line(final: true)` | End of request | `finished after N tool calls (shell×89, artifact_read×231, ...)` |
| `TaskSummarizer.record!` | After each tool | Bookkeeping for `plan_open?` / `unfinished_tasks` only; returns `nil`, emits nothing |

**Rendering rules (operational):**

- Checklist = completion contract clauses judged against the world: `File.file?` for deliverables, `finding_record` successes for findings, `ledger[:hosts]` for request-named hosts, last `unmet` gaps. Status flips only on those events.
- Row key = `[checklist status, kind of activity]`; the same key returns `nil` (no row). Decisions and the final row always print.
- Shell commands are segmented (pipes/chains outside quotes, heredocs and `\` continuations folded, `cd`/`export`/`echo`/assignments ignored, `$VAR` resolved from the command's own assignments) and phrased: `HTTP requests to <host>`, `<scanner> against <host>`, `python3 script`, `read <files>`, `search with grep in <file>`, `write <file>`.
- REPL contract: `on_tool.call('task', full_text, '')` - result empty, no truncation; `/debug` mirrors TASK and THINKING rows whole.

**Long-run pressure:** Loop.run does not abort on a round cap. Keep CORE_TOOLS until `may_finalize?`. Budget-hot turns skip extra counterfactual forks. Ctrl-C stops the turn.

![TaskSummarizer](diagrams/task-summarizer.svg)

Config (`~/.pwn/pwn.yaml` → `ai.agent`):

```yaml
task_summary: true              # master switch: Goal row + TASK rows (default on)
task_summary_llm: true          # LLM task decompose for Policy plans (default on; never used for the Goal row)
max_iters: 777                  # scars / overconf do not lower this request
```


## Tips

- SHIFT+ENTER = newline, ENTER = submit.
- `back` / `exit` returns to the plain REPL.
- Disable `auto_introspect` during noisy fuzz loops
  (`learning_auto_introspect_toggle(enabled: false)`), re-enable for the
  summary turn.
- Run `mistakes_list` before retrying something that failed last session -
  the fix may already be recorded.
- Leave `ai.agent.tool_router` on auto when running a local model - that
  cuts mis-routing a lot. Leave `ai.agent.plan_first` off: its plan never
  reaches the model, and on a local engine the hop costs minutes before the
  first tool. Tune `ai.agent.tool_preference` if you want recall / sessions
  ahead of `shell` on ties.
- Set `ai.reflect_engine:` to a frontier provider so lessons written to
  `~/.pwn/memory.json` stay high-signal even when the executing engine is
  local.
- `PWN::AI::Agent::Learning::Learning.export_finetune` and `Reward.export_dpo` turn
  successful sessions and preference pairs into supervised / preference
  datasets under `~/.pwn/finetune/`. `Curriculum.train_and_gate` can then
  fine-tune a local model and promote only when resolved-mistake margin,
  mean judge score, and a frozen smoke set all look healthy. Preference
  pairs should be real answer revisions and winning traces, not fix-commentary
  prose. `scrub_preferences` and the export filter enforce that.
  See [Reinforcement Learning](Reinforcement-Learning.md).

## RL feature flags (`PWN::Config::Env[:ai][:agent]`)

| Flag | Default | Effect |
|---|---|---|
| `critic` / `counterfactual` / `red_team_plan` | `nil` (auto) | ON for remote engines, OFF for ollama |
| `hindsight` | `true` | HER soft-relabel on failed turns |
| `policy` | `true` | Live tabular Q / REINFORCE. Advisory rank only. `false` disables. |
| `reward_llm` | `nil` (auto) | outcome/process judges use a cheap LLM teacher on remote even when `module_reflection` is false |
| `reward_model` | `nil` | optional cheaper model id for `Reward.judge` / `.prm` (nil = active engine default) |
| `reward_llm_timeout` | `12` | seconds for the cheap ORM chat (clamped 2..30) |
| `verify_as_reward` | `nil` (auto) | browser-grounded claim sample policy |
| `local_introspect` | `:failure_only` | ollama / openwebui end-of-turn introspect policy |
| `tool_preference` | same list as CORE_TOOLS (`memory_recall`, `session_recall`, `skills_recall`, `pwn_eval`, `shell`, `mistakes_record`, `mistakes_resolve`, `learning_note_outcome`, `memory_remember`, `skills_update`) | Rank bonus + Policy suggested-action order |
| `defer_introspect` | `true` | Post-answer Learning on a background thread |
| `prompt_cache` | `true` | Engine-native prefix cache (not Ollama / Open WebUI) |
| `mission_ledger` | `true` | Append one row per top-level mission to `~/.pwn/logs/mission_metrics.jsonl` |
| `mission_priors` | `true` | Inject the `MISSION PRIORS` block into act/recon prompts once 3 host-verified completions of the request class exist |

Full detail: [Reinforcement Learning](Reinforcement-Learning.md).

**See also:** [AI Integration](AI-Integration.md) ·
[MISSION CONTROL autonomy](Mission-Control-Autonomy.md) ·
[Skills, Memory & Learning](Skills-Memory-Learning.md) ·
[Mistakes](Mistakes.md) · [Reinforcement Learning](Reinforcement-Learning.md) ·
[Extrospection](Extrospection.md) · [Swarm](Swarm.md) · [Cron](Cron.md)

[← Home](Home.md)

## Intent routing

There is no request type. Greeting / howto / recall still use `request_intent`
for cheap short-circuits. Everything else is a goal: TaskSummarizer compass + CORE_TOOLS.

| Intent | Example | Behavior |
|--------|---------|----------|
| How-to | "how to do a ping sweep of a subnet using hping3?" | Short explanation with example commands only. No tools. A how-to phrase inside a request that has the structure of work (an act verb aimed at a login, address, URL, path or backticked name, in more than one clause) does not demote it: "ssh to ops@node-a, start the agent and show me how far it gets" is a Goal. |
| Greeting | "Howdy, it's cloudy." / "hi" | Fixed short ack. No tools, no LLM, no weather echo. |
| Recall | "what did I just say?" / "how did you respond?" | Cheap prior-turn answer from the session transcript. |
| Goal | "refactor Loop.run" / "find live hosts on this subnet" / "what color is a cherry" / "what's the weather in Draper today?" | Task compass + CORE_TOOLS. Stable trivia may finish as text. Current weather, news, prices, and scores are lookups: tools stay on and a text refusal is not completion. |

On how-to asks, memory SOPs about repo rubocop/rake hygiene are
kept out of the prompt so the model does not pivot into unrelated verification.

Keyword routing, unfinished-goal resume (`continue` / `resume`), and
write-then-read completion: [Session Workflow](Session-Workflow.md).

[← Home](Home.md)

