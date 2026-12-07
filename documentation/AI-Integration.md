# AI / LLM Integration - `PWN::AI`

The six Ruby clients now live under `PWN::AI::Providers`. Use `require 'pwn'`
for the full library, or require an individual client such as
`pwn/ai/providers/grok`. The old client constants and load paths are gone.
`ai.active` still names the engine; each engine's settings and saved credentials
now nest under `ai.providers.<engine>` (schema 19 moves a legacy `ai.<engine>`
mapping there, and `/model` hoists one on first use).

Direct chat, model catalogs, session summaries and the agent's conversational
replies use the new clients. A chat reply may use a configured hosted search,
but never local functions; disabling tools also disables that search. If you
ask for both a chat draft and a file with tools disabled, the draft is labeled
separately from the undelivered file. A proposed tool call is not executed or
counted as evidence of delivery. An OpenAI continuation outside a running
request can return text from tool results the caller already supplied. It does
not offer or execute another tool.

`PWN::AI::Agent::Loop` dispatches tool-calling turns to the same six clients
(`Loop::ENGINE_MODS`, keyed by `ai.active`) through `PromptCache`, so the agent,
the curses console and direct Ruby callers share one provider surface.

![Multi-provider integration](diagrams/ai-integration-tool-calling.svg)

## Supported engines

| Engine | Client | Auth | Notes |
|---|---|---|---|
| `openai` | `PWN::AI::Providers::OpenAI` | ChatGPT account grant or Platform `key:` | The credential selects the subscription or Platform catalog. |
| `anthropic` | `PWN::AI::Providers::Anthropic` | Console `key:` or `oauth.platform_access_token`; no consumer subscription enrollment | tool-use native |
| `grok` | `PWN::AI::Providers::Grok` | xAI `key:` or account device grant | Both use the xAI API; the account and granted permissions determine access. |
| `gemini` | `PWN::AI::Providers::Gemini` | Gemini API `key:` or desktop OAuth for `get_models` / `get_model` only | function-calling native |
| `ollama` | `PWN::AI::Providers::Ollama` | None on stock local server; `key:` required for direct cloud or a protected proxy | Direct Ollama server (default `http://127.0.0.1:11434`). Native `/api/chat` (`num_ctx`, `num_predict`, `keep_alive`, low `tool_temp`) and `/api/embed` for `PWN::AI::Memory::Index`. No prefix-cache field. |
| `openwebui` | `PWN::AI::Providers::OpenWebUI` | Gateway `base_uri:` and `key:` (API key/JWT); optional exchanged session for `get_models` / `get_model` only | Open WebUI gateway - OpenAI-compatible `/api/v1/chat/completions` plus proxied Ollama `/ollama/api/*`. Workspace tools such as Ask Jev run server-side through `tool_ids` on `chat` / `workspace_tool`. A client `tools` array on that same request disables them. |

> PWN is **model-agnostic**. `ai.providers.<engine>.model` is passed straight through to
choose a provider-supported model ID (or a tag from `ollama list`).
Provider-specific reasoning/endpoint compatibility logic still exists; changing
`base_uri` alone does not implement Azure or Bedrock authentication/protocols.

## Selecting an engine

```yaml
# ~/.pwn/pwn.yaml
ai:
  active: grok
  providers:
    grok:
      oauth:
        enroll: true    # Allow device login on a foreground request if no grant can be reused.
```

```ruby
# at runtime
PWN::Config::Env[:ai][:active] = :ollama
```

### Web search for Grok questions

To let Grok look up current information on a conversational turn, use the
`pwn-vault` REPL command and add `server_tools: [web_search]` under the existing
`ai` → `providers` → `grok` section. The setting is opt-in: omitting it or setting it to `[]`
does not enable search. An explicit `ai.agent.toolsets: []` also disables it.

Grok runs the search on its Responses endpoint; pwn-ai does not run a local
browser or shell for it. Offering search is not proof that the model used it.
`auto_extrospect` records environment changes; turning it on does not enable
Grok web search.

## Test model catalog access

Use `pwn-vault` to configure **one** provider, then run its line in a PWN Ruby
console. Each line counts entries in the response without printing credentials
or sending a generation request. An empty list means no entries were returned;
even a populated list does not establish permission to run a model or how a
request would be billed.

| Provider | Check with already configured credentials (no sign-in prompt) |
|---|---|
| OpenAI | `PWN::AI::Providers::OpenAI.get_models(non_interactive: true).fetch(:data).length` |
| Anthropic | `PWN::AI::Providers::Anthropic.get_models(non_interactive: true).length` |
| Grok | `PWN::AI::Providers::Grok.get_models(non_interactive: true).length` |
| Gemini | `PWN::AI::Providers::Gemini.get_models(non_interactive: true).length` |
| Ollama | `PWN::AI::Providers::Ollama.get_models.length` (no arguments; `GET /api/tags`) |
| Open WebUI | `PWN::AI::Providers::OpenWebUI.get_models(non_interactive: true).length` |

For a supported first sign-in, use the provider-specific opt-in below, **omit**
`non_interactive: true`, and run `get_models` yourself in a foreground terminal.
For example, with the Grok YAML above:

```ruby
PWN::AI::Providers::Grok.get_models.length
```

`PWN_NONINTERACTIVE=1` suppresses consent and key prompts for these checks; it
does not disable the catalog request or silent refresh of an existing grant.
To disable prompts for one provider, set `non_interactive: true` in its `oauth`
mapping. A caller cannot override that restriction by passing `false`.
Neither loading the vault, a missing key, nor a client ID authorizes enrollment.
A missing key may instead trigger a masked **API key** prompt on a terminal.
Use HTTPS for any remote endpoint that receives an API key, including a private
proxy. Vault encryption protects the key on disk, not on an HTTP connection.
Do not put tokens, device codes, consent URLs or unredacted configuration in
chat, shell history or logs.

### Choose the credential you intend to test

- **OpenAI / Grok:** Each tries its saved bearer, then a silent refresh. To
  permit a new device login when neither works, set `ai.providers.openai.oauth.enroll`
  or `ai.providers.grok.oauth.enroll` to the YAML boolean `true` (`oauth: true` is
  shorthand). Check the provider URL and code in your own browser. OpenAI
  distinguishes account subscription access from usage billed to a Platform
  API key.[1] With the built-in endpoints, an account grant lists
  `https://chatgpt.com/backend-api/codex/models`, while a Platform key lists
  `https://api.openai.com/v1/models`. xAI publishes an RFC 8628 device endpoint;
  that does not establish which models your account can use.[2] A denied device
  login is not retried with a key. New grants are bound to their client ID and
  full token endpoint (and, for OpenAI, the issuer). A registration mismatch
  stops the request without switching to a key. Older grants without this
  record use their configured or default registration until renewed. If the
  provider rejects a silent refresh and enrollment is off, PWN can fall back
  to a separately configured `key:`; leave it unset for an OAuth-only test.
- **Anthropic:** Use `ai.providers.anthropic.key` for a Console API key (`x-api-key`).
  Alternatively, obtain a short-lived **Claude API** access token for an
  authorized workspace outside PWN, through a separate Platform CLI sign-in
  (`ant auth login`) or Workload Identity Federation.[3][8] Supply the access
  token as `ai.providers.anthropic.oauth.platform_access_token` through the encrypted vault and
  replace it at expiry. PWN sends it only to `https://api.anthropic.com/v1`.
  PWN does not enroll Pro/Max subscriptions, refresh the token, read another
  client's login, or use Linked billing grants (a separate app integration).[4]
- **Gemini:** For OAuth, enable the Generative Language API in your own Google
  Cloud project and authorize your operator account on its consent screen.
  Create a **Desktop app** client. Google's quickstart requests both
  `cloud-platform` and `generative-language.retriever`.[5] PWN requests only
  `https://www.googleapis.com/auth/generative-language.retriever` for catalog
  reads. If your project refuses that scope, use a Gemini API key instead. Set
  `ai.providers.gemini.oauth.client_id`, `client_secret` and `enroll: true`; set
  `quota_project` only if needed. In a browser **on the same machine**, follow
  the consent URL back to the temporary loopback listener (PKCE); do not paste
  an authorization code into the console. Only `get_models` and `get_model`
  use this grant, against the official Generative Language API. PWN does not
  import Workspace, application-default or other clients' credentials. Use
  `ai.providers.gemini.key` for ordinary API access.
- **Open WebUI:** Normally set `ai.providers.openwebui.base_uri` and a gateway API key
  or JWT in `ai.providers.openwebui.key`. For a catalog session, ask the gateway
  administrator to confirm `ENABLE_OAUTH_TOKEN_EXCHANGE` is enabled and
  `OAUTH_TOKEN_EXCHANGE_TRUSTED_CLIENT_IDS` explicitly lists the client for
  which the IdP issued your access token. If the list is empty or the gateway
  cannot verify the client via token introspection, use normal web sign-in
  instead.[6] PWN cannot verify the gateway's allowlist for you. Set its HTTPS
  `base_uri`, `ai.providers.openwebui.oauth.provider` to the gateway's provider ID, and
  `enroll: true`.
  Enter **your own** already-authorized IdP access token at the masked prompt.
  PWN sends it once, directly over verified TLS to that gateway's
  `/api/v1/auths/oauth/{provider}/token/exchange`. PWN retains only the returned
  session bearer, its finite expiry and the gateway URI, never the upstream
  token. If disabled, denied, redirected or challenged for MFA, stop and use
  normal web sign-in. There is no automatic retry with the key. Only `get_models`
  and `get_model` use the exchanged session; other operations still use the
  ordinary gateway key/JWT.
- **Ollama:** Leave `ai.providers.ollama.key` unset for the stock local server. Direct
  access to `https://ollama.com` requires an Ollama API key; signing in on a
  local server for cloud features is a separate path.[7] Set `ai.providers.ollama.base_uri`
  to the server root and `ai.providers.ollama.key` to the key issued for that destination.
  For a protected proxy, use the proxy's key. The adapter appends `/api/tags`;
  it does not enroll in OAuth or import an Ollama login.

An enrollment flag controls **new** sign-ins, not existing grants. The adapters
that obtain or refresh grants update the current session and attempt to save
the result to the selected **existing encrypted vault**. Keep a refresh token
with the client and token endpoint that issued it. If you switch registrations,
sign in separately rather than copying the token. If persistence is not
confirmed, do not assume the next session can refresh, or that provider-side
rotation was undone. See [Configuration](Configuration.md#full-annotated-example),
[YubiKey vaults](YubiKey-Vaults.md) and [LLM auth troubleshooting](Troubleshooting.md#llm-auth).

## Engine-aware behavior

The harness adapts to the *class* of engine, not the model name:

| Concern | Frontier (`openai` · `anthropic` · `grok` · `gemini`) | Local / gateway (`ollama` · `openwebui`) |
|---|---|---|
| **PromptBuilder.budget** | full MEMORY / METRICS / MISTAKES / LEARNING / EXTRO blocks | tightened via `ai.providers.ollama.prompt_budget` (extro off by default) |
| **MEMORY ranking** | relevance-ranked when a local Ollama `embed_model` is reachable, else newest-first | relevance-ranked via `PWN::AI::Memory::Index` (`~/.pwn/memory.idx`) |
| **Tool schemas shipped** | Loop normally requests core-only schemas; explicit Registry callers may request more | `CORE_TOOLS` + top-K keyword matches when `ai.agent.tool_router` is on (default on). Ties also honor `tool_preference`. |
| **Pre-pass** | Can run when `plan_first` is enabled or calibration or budget history calls for planning | `plan_first` defaults on when no value is configured |
| **Intent route** | always | `request_intent` only (greeting / howto / recall cheap paths). There is no request type. Every other turn gets a TaskSummarizer compass and CORE_TOOLS. |
| **Few-shot** | none | `Learning.exemplars_for(request)` splices a prior successful trace |
| **Dispatch parsing** | strict | tolerant - Levenshtein tool-name repair + JSON5-ish arg cleanup, each repair fingerprinted into `Mistakes` |
| **Post-answer** | `auto_introspect` (deferred by default) | `auto_introspect` **+** `fact_check_local_final` (auto `extro_verify` on CVE/version-shaped claims). Deferred after the reply; specs/cron stay inline. |
| **Metrics bucket** | `metrics.json[:tools][name][:engines][:<engine>]` | same - the `TOOL EFFECTIVENESS` block is per-engine so local telemetry never blends with frontier |
| **Prefix cache** | Anthropic `cache_control` · OpenAI `prompt_cache_key` · Grok `x-grok-conv-id` · Gemini `systemInstruction` split (`ai.agent.prompt_cache`, default on) | none - Ollama / Open WebUI have no prefix-cache request field |

The `TASK` card is a proposed outline, not a record of tool execution. When it
recognizes an explicit list in the request, it shows those steps without adding
a reporting step. If the provider rejects the planning request (HTTP 403), pwn-ai
stopped before dispatching the first local tool. The warning carries the
denial class (`credentials`, `quota`, `policy`, `edge`, `plan` or `access`),
the provider's own one-line explanation (`Provider said: …`) and the edge
request ID (`cf-ray`) when there is one; the RN debug log carries the status,
the diagnostic response headers and the whole redacted body
(`PWN::AI::HttpRetry.response_detail`). Request headers are never logged and a
credential the provider echoes back is scrubbed from the body first.

For Grok, if xAI says your subscription does not include the reasoning effort
sent with the request, pwn-ai names that effort in the warning. Use `/model grok`
to choose another effort. A model limitation is reported separately.

xAI delivers a model-safety refusal as `HTTP 403
{"code":"permission-denied","error":"I'm sorry, I can't help with that request."}`
and judges the whole conversation: the same system prompt and request pass
with a shorter history and fail once enough tool results have accumulated.
`PWN::AI::Agent::ProviderHop` treats a `policy`, `edge` or `access` denial
during a mission as a judgement of the payload, not a crash: it spills the
oldest tool batches to artifacts (`keep_pairs` 3, then 1), appends a
`[pwn-ai] The provider rejected the previous request payload …` notice and
retries the hop; after two refused recoveries the mission ends with
`[pwn-ai] provider refused the request payload … Provider said: …` and a
`/model` hint. `credentials`, `quota` and `plan` denials still propagate.

## Teacher-student reflection

`ai.reflect_engine` decouples *doing* from *learning-about-doing*:

```yaml
ai:
  active: ollama            # the local model executes tools and answers
  reflect_engine: anthropic # a frontier model writes the durable Memory :lesson
```

`PWN::AI::Agent::Learning::Reflect.on` temporarily flips the active engine for the
introspection call only, so the local model reads back distilled reasoning it
could not have produced itself.

## Direct client use (no agent)

```ruby
resp = PWN::AI::Providers::Anthropic.chat(
  messages: [{ role: 'user', content: 'Explain CVE-2024-1234 in one line' }]
)
puts resp[:content]
```

## Model diversity in Swarm

Because each persona in [`agents.yml`](Swarm.md) can override `engine:` and
`model:`, an `agent_debate` can compare different models on the same provider
or several *different providers* against each other - real
antagonism, not one model role-playing three voices. The same mechanism backs
`ai.agent.escalation_persona`: when a local model is stuck, `Loop.run` asks a
frontier persona for a 3-line corrective hint and injects it as a synthetic
tool result.

**See also:** [pwn-ai Agent](pwn-ai-Agent.md) ·
[Agent Tool Registry](Agent-Tool-Registry.md) · [Swarm](Swarm.md) ·
[Configuration](Configuration.md)

## Sources

[1] https://learn.chatgpt.com/docs/auth — OpenAI authentication
[2] https://auth.x.ai/.well-known/openid-configuration — xAI authorization-server discovery
[3] https://platform.claude.com/docs/en/manage-claude/authentication — Claude API authentication
[4] https://platform.claude.com/docs/en/manage-claude/oauth-apps/overview — Claude Platform OAuth and Linked billing
[5] https://aistudio.google.com/docs/oauth — Gemini API OAuth quickstart
[6] https://docs.openwebui.com/features/authentication-access/auth/sso — Open WebUI SSO and token exchange
[7] https://docs.ollama.com/api/authentication — Ollama API authentication
[8] https://platform.claude.com/docs/en/cli-sdks-libraries/cli/authentication — Claude Platform CLI authentication

[← Home](Home.md)
