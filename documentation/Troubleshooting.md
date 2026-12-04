# Troubleshooting

## "Which capabilities are broken on this host?"

Run the built-in doctor - it tells you exactly which native gem or external
binary is missing, what OS package provides it, and which `PWN::` constants
are degraded as a result:

```bash
$ pwn setup            # or: pwn_setup / pwn --setup
```

Then fix a subset:

```bash
$ pwn setup --profile web        # or: net · sdr · vision · voice · db · hardware · exploit · full
$ pwn setup --deps --dry-run     # show the apt/dnf/pacman/brew/port commands without running them
```

See [Installation](Installation.md#pwn-setup--the-post-install-doctor--provisioner)
for the full profile table and `PWN::Setup` API.

## `[pwn] ~/.pwn schema is stale - run pwn setup --migrate` on launch

Your `~/.pwn` state files were written by an older PWN release than the one
now running. The launcher checks `PWN::Config::Migrate.needed?` on every start.

```bash
$ pwn setup --migrate            # verify each state file against its owning module
$ pwn setup --migrate --fix      # + backup → schema migrations → repair → vault backfill
$ pwn setup --migrate --dry-run  # report only
```

Corrupt / incompatible files are moved to `~/.pwn/quarantine/` (never
deleted). Recovery copies go to one shared generation under `~/.pwn/backup/`
first; the store keeps seven generations total. See
[Backup Retention](Backup-Retention.md). Missing config keys added by the new release are deep-merged into
your encrypted `~/.pwn/pwn.yaml` **under** your existing values. See
[Installation § Upgrading](Installation.md#upgrading--pwn-state-migration-pwnmigrate).

## `KeyError` / `NoMethodError for nil` reading memory / metrics / mistakes / cron / agents

Same cause - the on-disk shape predates the current loader.
`pwn setup --migrate --fix` will quarantine or repair the offending file
and re-seed a valid one on next write.

## `LoadError` / `cannot load such file -- pg` (or rmagick, pcaprub, ...)

A native extension failed to compile because its OS headers weren't present
at `gem install` time. `pwn setup` knows the mapping for every package
manager and will install the headers **and** rebuild the gem:

```bash
$ pwn setup --profile db      # pg / sqlite3
$ pwn setup --profile vision  # rmagick / rtesseract / oily_png / gruff
$ pwn setup --profile net     # pcaprub
```

The runtime is `autoload`ed, so a missing extension only surfaces when you
touch the constant that needs it - the rest of PWN keeps working.

## `nmap` / `chromium` / `gqrx` / ... not found on `$PATH`

Same fix - `PWN::Setup::TOOLCHAIN` maps every wrapped binary to its OS
package on `apt` / `dnf` / `pacman` / `brew` / `port`:

```bash
$ pwn setup --profile web     # chromium · geckodriver · burpsuite · zaproxy · sqlmap · tor
$ pwn setup --profile sdr     # gqrx · rtl_sdr · hackrf_info · SoapySDRUtil · multimon-ng · sox
```

## SHIFT+ENTER submits instead of newline

`pwn-ai` / `pwn-asm` need the terminal to send a *distinct* code for
Shift-Enter. Under **tmux** both sides must be configured:

```tmux
# ~/.tmux.conf
set -s  extended-keys on
set -as terminal-features 'xterm*:extkeys'   # replace xterm* with your $TERM
```

Then fully **detach and re-attach** (a `source-file` isn't enough for
`terminal-features`). Verify with `tmux display -p '#{client_termfeatures}'`
- it must include `extkeys`.

## `502 Bad Gateway` from a proxy plugin

The upstream (Burp/ZAP) isn't listening. Check:

```bash
ps aux | grep -E 'burp|zap'
ss -tlnp | grep -E ':8080|:1337'
```

Restart via `PWN::Scan::BurpSuite.start` / `PWN::Scan::Zaproxy.start` or
fix the port via `pwn-vault` (`~/.pwn/pwn.yaml`).

## `Psych::DisallowedClass` on cron/agents YAML

Fixed in current `PWN::AI::Cron` / `Swarm` - both loaders now pass
`permitted_classes: [Symbol]`. If you see it, `gem update pwn`.

## Agent stops before verified completion

Inspect the request log under `~/.pwn/logs/` (or `PWN_DEBUG_DIR`) and the
persisted request/verification checkpoint. Increasing `max_iters` is not a
completion fix: current Loop does not finalize merely because that count was
reached. Preserve failure evidence and resume the unfinished objective; see
[Session Workflow](Session-Workflow.md) and [Harness Evaluation](Harness-Evaluation.md).

## `Ollama: A requested action was not processed.` ends a mission

The reply carried tool calls that the provider adapter could not replay, so the
Loop showed the text and finished the request instead of running them. The
request log (`PWN_DEBUG_DIR`) shows `DisplayReply.initialize` right after the
provider hop with `pending_action=true` and no `normalize_llm` line. Ollama and
Open WebUI stream bodies arrive as binary chunks; current adapters retag every
valid UTF-8 body (text and tool replies alike), so a `…` or `—` in a tool reply
is replayed normally and only invalid bytes raise `response contains invalid
UTF-8`. If you still see it, upgrade the gem; a mission cannot complete while
its tool calls are being discarded.

## `repository protection: Errno::EACCES` from engagement_open / finding_record

Every tool handler runs inside the mission sandbox, which grants writes only
to the request workspace, scratch, the deliverable paths and a few `~/.pwn`
state roots. The harness's own evidence stores (`~/.pwn/engagements`,
`~/.pwn/findings.jsonl`) are *controller* persistence and are deliberately
outside those grants, so a mission that called `engagement_open` used to get
`repository protection: Errno::EACCES` and the Mistakes ledger then repeated
"check permissions and ownership" — the host's permissions were never the
problem. `PWN::AI::Agent::Dispatch::CONTROLLER_STORE_TOOLS` (`engagement_open`,
`engagement_close`, `engagement_status`, `finding_record`, `chain_score`) now
run on the controller; `finding_report` stays sandboxed because it writes the
operator's deliverable path. A remaining `repository protection` error means
a tool wrote outside its grants: it is classed `sandbox_denied` in the
Mistakes ledger, not as a permission problem.

## `SCOPE_DENY: out_of_scope: swagger.json` (or a `.bin` handle, `index.html`, `127.0.0.0`)

With an engagement active, every tool argument is checked against its scope.
The free-text scanner used to treat any `name.ext` token as a hostname, so
local files (`swagger.json`), artifact handles (`7d116810.bin`), code
(`JSON.parse`) and a CIDR's network address (`127.0.0.0` from `127.0.0.0/8`)
were refused as out-of-scope hosts, `engagement_open`'s own arguments were
judged against the *previous* engagement (so re-scoping always failed), and
each refusal was recorded as a tool failure that the extinguish rule then
used to forbid the correct command. `PWN::Engagement.scope_targets` now reads
URLs (a `$port` variable in the authority no longer hides the host), typed
`host`/`url`/`target` fields, bare IPv4/IPv6 (a bare `::` is not an address)
and dotted names only when their last label is a known TLD / special-use
name or a network cue precedes them (`nmap`, `curl`, `ssh user@`, `Host:`,
`--host`); `ops.each`, `sys.stdin`, `json.tool` and an e-mail address in a
login payload are not hosts; an IPv4 CIDR is checked as a range;
`engagement_*` tools are not scope-checked;
and `SCOPE_DENY` / `ROE_DENY` results are policy decisions
(`Mistakes.harness_decision?`), never failure signatures. A `SCOPE_DENY` you
still see names a real network target outside `scope_cidrs` /
`scope_domains`: widen the engagement with `engagement_open` or pass the
host explicitly.

## `finding_record` keeps failing and the mission hunts for its own findings

`finding_record` used to raise the first `ArgumentError` it met (affected_asset,
then poc, then confidence, then evidence, then "evidence path does not
exist"), discard everything the model had supplied, and answer `op=query`
with `[]`, so a mission could spend hours re-recording one issue and
searching `~/.pwn` for findings that were never stored. It now answers one
structured result, `{"success":false,"code":"FINDING_INCOMPLETE",
"draft_id":…,"missing":[…],"invalid":{field: what is accepted},"kept":[…]}`,
with every gap at once (including the CVSS score the vector computes to), and
keeps the payload host-side in `~/.pwn/finding_drafts.jsonl`. A retry with
`op=record, id=<draft_id>` only has to carry the missing or corrected fields;
the draft is deleted when the row records. `op=query` returns `{findings:,
drafts:}`, the PROGRESS ledger lists each draft with what it still lacks and
names the next call, and `FINDING_INCOMPLETE`, `SCOPE_DENY`, `ROE_DENY` and
identical-payload checkpoints are harness decisions
(`Mistakes.harness_decision?`), never failure signatures — a run can no
longer "extinguish" `finding_report` or `finding_record` by calling them
while it has nothing recorded. Evidence must still be real: existing absolute
files (write them under the runtime workspace or the deliverable directory
first) or `artifact_handles` from earlier tool results.

## Mission ends with `Ollama incomplete native stream … missing terminal done frame`

A provider stream that stops before its terminal frame (Ollama reloading the
model under memory pressure, a connection reset mid-reply) used to propagate
out of `Loop.run` as a `RuntimeError`, ending the mission with no final text
after however many hours it had run. `PWN::AI::HttpRetry.retryable?` now
classes truncated / malformed streams, `end of file reached`, `Connection
reset` and `Broken pipe` as transient, so both retry layers
(`RequestRuntime#call` with backoff, then `Loop`'s engine-blip path) resend
the same payload like they do for a 504. If the error persists through every
attempt the run still ends with `[pwn-ai] engine hop failed after N tries: …`
as its final text.

## `PAGING_LOOP`: artifact_read answered with a redirect

The history keeps `ai.agent.history_keep_tool_pairs` (6) tool pairs, so a
model that reads a 50 KB file in 1 KB `artifact_read` pages has lost page 1
by page 7 and can never assemble the whole; mission 74872852 paged one file
231 times. After that many pages of one handle or path in a request,
`PWN::AI::Agent::Progress.paging_redirect` answers the next page with
`{"success":false,"code":"PAGING_LOOP",…}` naming the source, the pages read
and the total size, and points to `artifact_grep(pattern:)`, a shell/python
one-liner over the file, a larger `length` for one span, or recording the
finding already in hand. It fires once per source, resets after an
`artifact_grep` of that source, never fires once `eof` was reached, and is a
harness decision (not a failure signature). The PROGRESS ledger lists such
sources as `paged by hand: <source>×N`.

## Long mission keeps re-fetching the same pages

With `ai.agent.history_keep_tool_pairs` (default 6) the model only sees its
last six tool results; a 32k-context local model has no memory of hour-one
by hour-two. `PWN::AI::Agent::Progress` keeps a host-owned ledger of every
dispatch (tool counts, URLs and hosts requested, files written, findings
recorded, engagement state, the last unmet list) and re-injects it after each
compaction as the `[pwn-ai] PROGRESS` message, so repeated recon shows up as
"already requested". A text-only reply that failed the evidence check is kept
only as a 1 200-character head (the full text is in the request log) and ages
out of history instead of being pinned behind the request.

## Local model cannot read its own tool output

With a local engine the inline tool-result budget is 1024 bytes, so a 2-5 KB
`curl` or `nmap` result is spilled to an artifact and the model has to page it
with `artifact_read`. Pages are sized from that budget (`Result.page_length`,
384 bytes at the floor; previews `Result.preview_length`). If the model spends
its iterations reading pages, raise `ai.agent.artifact_max_tokens` (for
example `4096`: inline results up to 4 KB, ~2 KB pages) or
`ai.providers.ollama.result_max` for a model with a larger `num_ctx`.

## A tool is stuck at 0 % success

If you've since fixed the tool, wipe the stale telemetry so it stops steering
the agent away: `metrics_reset(confirm: true)`.

## LLM auth

Start with the [one-provider `get_models` check](AI-Integration.md#test-model-catalog-access),
not a chat request. The `AI engine` row in `pwn setup` describes local settings.
For Gemini and Open WebUI, **model catalog only** means `get_models` and
`get_model`, not chat. `ok` is not a live login, and `OAuth enrollment requested;
no grant yet` is not an authenticated account. Edit the active provider through
`pwn-vault`.

| Symptom | What to check |
|---|---|
| OpenAI or Grok asks for an API key, not a device code | Neither a missing key nor a client ID opts in. For an account login set that engine's `oauth.enroll: true`, then call `get_models` in a foreground terminal. A reusable grant skips the prompt. `non_interactive: true` and `PWN_NONINTERACTIVE=1` forbid new consent. |
| OpenAI or Grok reports a refusal or lists unexpected models | Check which account approved the device code and whether a separate API key was configured. A silent refresh failure with enrollment off can select that key; a denied device login does not. A subscription does not guarantee API-key permissions or a particular model. |
| Anthropic rejects old `oauth` settings or returns 401/403 | Do not copy old subscription bearers or refresh tokens into new fields. Use a Console API key, or renew an authorized Claude API workspace token outside PWN and replace `oauth.platform_access_token`. A configured Platform token takes precedence; rejection does not switch to API-key billing. |
| Gemini consent, callback or catalog access fails | Check the operator-owned **Desktop app** client ID/secret, Generative Language API, consent user, catalog scope and any quota project. Use the printed URL on the same machine so Google can return to the loopback listener. Keep the official API base for OAuth. Do not import Workspace credentials or broaden the scope to get past a denial. Noncatalog calls still need `ai.providers.gemini.key`. |
| Open WebUI exchange is disabled, denied, expired, or asks for MFA | Stop and sign in through the normal Web UI. Check the HTTPS gateway, provider ID and the administrator's explicit trust for your OAuth client. Do not disable MFA or put the IdP token in `key:`. Catalog listing and detail use the same gateway-bound session; it must have a finite future expiry and is not automatically renewed. Other calls need a gateway-issued key/JWT. |
| Ollama reports `MISSING`, is unreachable, or rejects OAuth | Check `ai.providers.ollama.base_uri`. For a stock local server, check `ollama serve`; no key is needed. For direct `https://ollama.com` access, set `ai.providers.ollama.key` to your Ollama API key. A protected proxy needs its own key. Remove unsupported OAuth settings rather than importing a desktop login. |

If a grant works now but not after restart, check the selected vault and its
decryptor or YubiKey. A session-only or unconfirmed save is not a rollback of
the provider's grant. For support, record the engine, operation and HTTP status,
not the access token, code, consent URL, Authorization header or vault contents.

## Diagrams won't rebuild

```bash
$ pwn setup --profile vision   # installs graphviz (dot)
$ cd documentation/diagrams && ./build.sh
```

## `No supported package manager found`

`PWN::Setup` supports `apt-get`, `dnf`, `pacman`, `brew`, and `port`. On other
systems use `pwn setup --dry-run --profile <name>` to print the package
list, then install equivalents by hand.


## pwn-ai shows the same task line twice

**Cause:** older dual-emit paths or `about_to` restating the full goal every batch.

**Current behavior (v0.5.684+):**

1. `Loop.task_summary_about_to!` is the only about_to entry.
2. `TaskSummarizer.about_to` builds distinct lines with `tool_counts_phrase` + `intent_phrase`.
3. `duplicate_brief?` / `last_brief_fp` suppress identical fingerprints (`nil` = no emit).
4. Full goal appears on `emit_plan!` only when a plan exists.

If you still see doubles, confirm you are on a build with `lib/pwn/ai/agent/task_summarizer.rb` containing `last_brief_fp` and restart the REPL so the module reloads.

## Agent stops early / "iteration budget exhausted"

When unresolved budget-exhaustion mistakes dominate, the Loop does **not** abort the request. There is no `[pwn-ai] iteration budget exhausted` final. Loop keeps CORE_TOOLS until `may_finalize?`. Ctrl-C stops the turn. OpenGoal stays until a real final so `continue` reloads the same request. Old budget scars do not end this request.

[← Home](Home.md)
