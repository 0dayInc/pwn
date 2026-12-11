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
`engagement_close`, `engagement_status`, `finding_record`, `chain_score`,
`mistakes_record`, `mistakes_resolve`, `learning_note_outcome`, `progress_note`) now
run on the controller; `finding_report` stays sandboxed because it writes the
operator's deliverable path. A remaining `repository protection` error means
a tool wrote outside its grants: it is classed `sandbox_denied` in the
Mistakes ledger, not as a permission problem. A mission that ended
`[pwn-ai] blocked: Uncertain side effect: mistakes_resolve …; learning_note_outcome …`
was this bug: the bookkeeping handlers died on their lock files inside the
worker and their failure envelopes were treated as interrupted mutations.
A store handler's returned failure is now `failed` (replayable); a real
blocker (timeout, interrupted mutation) still withholds the final text, because
a success claim the host could not verify must not become the answer.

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
`scope_domains`; the operator widens the engagement (the request names the
hosts), the mission reports the host as a blocker.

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

## `finding_report` answers `EXTINGUISHED` / `checkpoint`, PROGRESS says `findings recorded: 0` after recording, the PDF shrinks to 609 bytes

A 41-hour web-application mission (e865f037, 9,995 tool calls) recorded eight
findings in its first 29 hours and then never finished, for six reasons that
were all the harness's:

1. `finding_report(format: 'list')` was fenced as a repeated payload (the
   read-detection only looked at tool *names* such as `*_list`), answered
   `checkpoint`, and the per-turn repeat guard then marked the payload
   `EXTINGUISHED` — 22 list calls over five hours returned nothing while the
   model asked what it had recorded. `Dispatch.read_only?` now classes
   evidence-store reads by their arguments (`finding_record op=query|gaps`,
   `finding_report format=list` or no format and no path,
   `engagement_status`) as `:read`: never fenced, never replay-denied. A
   harness decision (`SCOPE_DENY`, `ROE_DENY`, `FINDING_INCOMPLETE`,
   `PAGING_LOOP`, `REPORT_EMPTY`, a checkpoint) also skips the repeated-failure
   guard entirely (`loop.rb`: no `turn_fails`, no counterfactual, no
   extinguish), and a `FINDING_INCOMPLETE` answer resets the identical-payload
   fence because it asks for the same call once the evidence file exists.
2. A successful `finding_record` row is ~3 KB, so the result was spilled to an
   artifact whose preview lost the `claimed_severity` field the ledger keyed
   on: `Progress` counted zero findings for 41 hours and kept telling the model
   to "record each issue you have already confirmed". `note_findings!` now
   counts the operation that succeeded (`op` record/chain, the default) and
   reads the draft id from the nested controller result.
3. `RequestRuntime` marked every failed mutation `uncertain` unless the result
   carried `exit`/`stdout`, so a `FINDING_INCOMPLETE` answer, a `SCOPE_DENY`,
   a checkpoint or an `ArgumentError` from argument validation left the
   payload replay-denied (`uncertain_side_effect`) and finally blocked the
   final answer (`terminal_effect_blocker`). A controller decision is returned
   before any store is touched and a validation error raises before one, so
   both are `failed` now (`controller_decision?`,
   `rescue ArgumentError, KeyError, JSON::ParserError`).
4. `engagement_open` let the model widen its own scope — e-mail domains
   lifted from payloads (and their `%40`-mangled twins), `169.254.0.0/16` and
   unrelated public hosts were added across 20+ calls to silence denials. The
   request is the authorization:
   `PWN::Engagement.unauthorized_scope` refuses (as `SCOPE_DENY`, engagement
   unchanged) any entry that is not a request target, not quoted in the
   request, not a loopback alias of a loopback target, not a CIDR holding a
   target IP and not a subdomain of a target.
5. Most of the 127 `SCOPE_DENY` results were not hosts: `127.0.0.1$p` /
   `127.0.0.1${path}` / `127.0.0.1;` (a shell variable or `;` glued to the
   authority), `40example.com` (from `user%40example.com` in a URL), `ASP.NET`,
   `urllib.parse`, `self.link`, `findings.jsonl`. `scope_targets` now expands
   in-command `NAME=value` variables, takes the literal part of an authority
   (cut at `$`, trailing punctuation dropped), skips tokens inside a URL
   query / `%XX` escape, uppercase labels without a network cue, code
   receivers (`self`, `this`, `cls`, …) and data files (`.jsonl`); `host`,
   `scan`, `probe` are no longer cue words.
6. `finding_report(format: 'pdf', path: <deliverable>)` without `engagement:`
   rendered the empty `default` bucket over the 28 KB report (609 bytes,
   `findings: 0`). It now defaults to the active engagement and answers
   `{"code":"REPORT_EMPTY","findings_by_engagement":{…},"next":…}` without
   writing when the chosen engagement has no rows but the store does.

The run also never produced a final: the request said "once complete, write a
PDF" and the PDF existed from hour 36, but nothing asked for the answer.
`Progress.finish_steer!` runs after every tool batch: once every clause of
the request is satisfied on the host (`Progress.complete?` — deliverable
written, findings recorded, named hosts probed, no evidence-check gap; a
request with only host clauses never completes this way) it appends one
`[pwn-ai] COMPLETE: …` notice asking for the final answer and, when the
request names a deliverable (writing it was the model's own completion
claim), from the third such batch on every third hop answers with
`tool_choice: 'none'` (`take_final_hop!`); an open-ended assessment gets the
notice once and keeps deciding for itself. The TASK pane shows `redirected: COMPLETE: all clauses
satisfied; final answer requested`. The request's own clauses are the only
trigger — never a budget or an iteration count — and `may_finalize?` still
judges the answer.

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

## Mission ends with `Grok denied the request (HTTP 403 …)` after hours of work

A provider 403 on `chat/completions` used to end the mission at once with a
fixed sentence and no response body, so the RN log could not say why. The
denial now logs its status, diagnostic response headers (`cf-ray`,
`x-request-id`, …) and whole redacted body (`http_body=` in the RN log) and the
operator line carries `Provider said: …` with a denial class.

xAI answers a model-safety refusal as `HTTP 403
{"code":"permission-denied","error":"I'm sorry, I can't help with that request."}`.
It judges the whole conversation: a mission whose history had accumulated
SSH-probe scripts with credentials and key-directory listings was refused
on its 45th hop, while the same system prompt, request and final tool batch
with one fewer old tool batch were accepted. `PWN::AI::Agent::ProviderHop`
now spills the oldest tool batches to artifacts (`keep_pairs` 3, then 1),
appends `[pwn-ai] The provider rejected the previous request payload …` and
retries; after two refused recoveries the mission ends with
`[pwn-ai] provider refused the request payload … Provider said: …` and a
`/model` hint. Lower `ai.agent.history_keep_tool_pairs` or switch engines if
one provider keeps refusing a legitimate engagement.

## `VAULT_REDACTION_FAILED` on a file the model wrote itself

`artifact_read` runs every tool result through `PWN::Vault.redact` so vault
secrets reach the model as `{{vault:label}}` handles. A failure in that pass
withheld the whole result and named no cause, so the model retried blind.
The redaction is now retried once and the failure names the exception class
(`Vault redaction failed twice (IOError, then IOError)`); the whole exception
is in the RN log under `exception Dispatch.vault_redact <tool>`.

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
dispatch (tool counts, the endpoints and hosts each call reached with repeat
counts, files left on disk, findings recorded, reports rendered, engagement
state, the gaps the last evidence check left open) and re-injects it after
each compaction as the `[pwn-ai] PROGRESS` message, so repeated recon shows
up as `/api/Auth/Login×83`. The block's byte budget is spent on the
checklist and `next:` first; the endpoint, host and file lines shrink to
"most repeated first … +N more", never the other way round. A text-only
reply that failed the evidence check is kept only as a 1 200-character head
(the full text is in the request log) and ages out of history instead of
being pinned behind the request.

## Report rendered from findings nobody reproduced is accepted as the final

A `finding_report` render over rows whose `verification_status` is still
`not_executed` (recorded by an earlier session, or recorded this run without
`finding_record op=verify`) is a claim, not a result. `Progress.issue_work`
counts the reported engagement's rows; while a request-named target was
probed and none of those rows was reproduced, the checklist shows
`reported findings reproduced: 0 of N` open, the PROGRESS `next:` names
`finding_record(op: 'verify', id: …, kind: 'http' or 'script', impact: …)`
for the pending ids, the final is bounced with
`issue_work_unverified:0 of N findings in <report> reproduced (N never
executed)`, and a repeated final over the same rows ends as
`[pwn-ai] blocked … Reported findings were not reproduced`. Verify the rows
(a PoC whose output lacks the impact publishes the finding as `info`) and
re-render. A `REPORT_EMPTY` answer now says whether the findings held under
another engagement were recorded by this request (`call finding_report
again with engagement: …`) or by an earlier one (verify them first).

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


## pwn-ai shows the same task line twice, or a TASK row that ignores the TOOL rows

**Cause (fixed):** TASK rows used to be built by `TaskSummarizer` from a plan
index that code-editing regexes advanced (or never advanced), so the row said
"write the report" while 300 TOOL rows paged a dump file.

**Current behavior:**

1. `Loop.task_summary_about_to!` is the only TASK entry; it calls
   `Progress.task_line(tools:)`, a rendering of the host-owned ledger for the
   batch about to run, emitted right before its TOOL rows.
2. The row is `k/n done - <open clauses> - now: <activity>`; it prints only when
   a clause flipped, the kind of activity changed, a harness decision redirected
   the model, or the request ended. Identical renderings return `nil`.
3. Clauses flip on world events only (file on disk, `finding_record` success,
   request host probed). Nothing in a tool result's wording closes one.
4. The Goal row (`TaskSummarizer.emit_plan!`) appears once on submit with the
   checklist and the steps you numbered.

Read the R1 request log (`/debug`): every TASK and THINKING row is mirrored
there in full next to the `tool <name> request:` / `result:` entries it
describes, so a mismatch is visible in one file. If TASK rows stop appearing
entirely, confirm `ai.agent.task_summary` is not `false`.

## Agent stops early / "iteration budget exhausted"

When unresolved budget-exhaustion mistakes dominate, the Loop does **not** abort the request. There is no `[pwn-ai] iteration budget exhausted` final. Loop keeps CORE_TOOLS until `may_finalize?`. Ctrl-C stops the turn. OpenGoal stays until a real final so `continue` reloads the same request. Old budget scars do not end this request.

[← Home](Home.md)
