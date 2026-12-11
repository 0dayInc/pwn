# Configuration - `~/.pwn/pwn.yaml`

Provider and module configuration lives in **one encrypted YAML file**, loaded by
`PWN::Config::Mgmt.refresh_env` at driver startup and exposed in-process as the
module **`PWN::Config::Env`** (it answers Hash calls such as `[]`, `dig` and `fetch`;
nested settings are mutable) with a redacted copy at `PWN::Config::Env::Redacted`.
`PWN::Config::Mgmt` is configuration management (template, load, relocate, redact);
`PWN::Vault` is only the encryption. Vault keys follow the module namespace with
the `PWN::` root dropped: `PWN::AI::Providers::Grok` reads `ai.providers.grok`,
`PWN::Bounty::HackerOne` reads `bounty.hackerone`, `PWN::SCM::Github` reads
`scm.github`, `PWN::Runtime::REPL::Mesh` reads `runtime.repl.mesh`. `pwn setup
--migrate --fix` (schema 25) moves older `ai.<engine>`, `plugins.*`, `ai.tui`,
`ai_sandbox`, `memory` / `sessions` / `cron` keys onto those paths without
changing their values (schema 24) and seeds `ai.agent.skill_rag` (schema 25).

The file is **AES-encrypted at rest** by `PWN::Vault`. Legacy CBC key/IV
values live in a sibling **`~/.pwn/pwn.yaml.decryptor`** file (or in
`PWN_DECRYPTOR_KEY` / `PWN_DECRYPTOR_IV` env vars). Explicitly selected
[YubiKey vaults](YubiKey-Vaults.md) instead use an authenticated hardware-derived
AES-GCM envelope and need no software decryptor. Never edit ciphertext by hand;
use the **`pwn-vault`** REPL command, which edits a private temporary copy,
re-encrypts before replacing the original, and reloads `PWN::Config::Env`. If `PWN::Config::Mgmt` rejects the
edited file, the editor reopens until the vault loads cleanly, so you do not
leave the REPL stuck on a decrypt / re-edit / encrypt loop.

If `~/.pwn/pwn.yaml` does not exist on first run, `PWN::Config::Mgmt.default_env`
writes the configuration template, encrypts it, and generates the legacy
decryptor. Its `'optional - ...'` / `'required - ...'` strings are placeholders,
not credentials. New vaults do not request provider enrollment.
`default_env(yubikey: { slot: 2 })` explicitly
selects hardware protection for a new vault and omits that sidecar; it does not
provision the device slot or silently convert an existing file.

> **Before configuring**, run `pwn setup` - the
> [doctor](Installation.md#read-only-doctor-default)
> reports local vault and active-engine credential status, not live provider
> authorization. Gemini and Open WebUI OAuth credentials are labeled **model
> catalog only**; a pending sign-in is not a credential. Direct Ollama cloud
> access needs a key even though stock local Ollama does not. Use the
> [catalog check](AI-Integration.md#test-model-catalog-access)
> to test the configured route without sending a prompt to a model.
> After `gem update pwn`, run `pwn setup --migrate --fix` - `PWN::Config::Migrate`
> deep-merges any keys the new `PWN::Config::Mgmt.env_template` added into your
> encrypted `pwn.yaml` **without overwriting your values**.

---

## Full annotated example

Edit the existing provider block through `pwn-vault`. `~` below means unset.
For device login, Google desktop consent or gateway token exchange, change only
the intended provider's `oauth.enroll` to the YAML boolean `true` and supply
its prerequisites. A client ID or a blank API key does not opt in.
`enroll: false` prevents a catalog call from starting a new sign-in; it does
not revoke or suppress an already cached grant. Anthropic and Ollama do not enroll.

```yaml
# ~/.pwn/pwn.yaml  (shown DECRYPTED - file is AES-encrypted on disk)

ai:
  active: grok                     # Which engine backs `pwn-ai`. One of: openai | anthropic | grok | gemini | ollama | openwebui. Its settings live under ai.providers.<engine>.
  module_reflection: false         # Master gate for LLM self-analysis (SAST triage, Burp enrichment, Learning.llm_reflect).

  sandbox: off                     # pwn-ai capability sandbox for shell / pwn_eval: off | permissive | strict (strict/permissive run isolated workers under PWN::AI::Sandbox).
  providers:                       # One mapping per engine. Vault key = ai.providers.<engine>.<setting>; /vault edit ai providers <engine> opens it.
    grok:
      base_uri: https://api.x.ai/v1  # Use the official API for account testing.
      key: ~                         # Independent xAI API key; leave unset for an account-only test.
      model: <model-id>              # Model id sent on every chat / tool-loop request. See provider docs / API for currently-supported ids.
      system_role_content: 'You are an ethically hacking xAI Grok agent.'   # Base system prompt (MEMORY/SKILLS/LEARNING/EXTROSPECTION blocks are appended to this).
      temp: 1.0                      # Sampling temperature passed to the chat endpoint.
      max_prompt_length: 256000      # Soft input-context ceiling (chars) used for prompt truncation / chunking.
      oauth:                         # RFC 8628 public client; no client_secret.
        enroll: false                # Set true to allow device login if a grant cannot be reused.
        client_id: ~                 # Built-in public client unless explicitly overridden.
        scope: 'openid profile email offline_access grok-cli:access api:access'
        token_uri: https://auth.x.ai/oauth2/token
        bearer_token: ~              # Filled by a successful grant; reused while usable (xAI access tokens last 6 h).
        refresh_token: ~             # Used for silent refresh when needed. Single-use: every refresh rotates it.
        # Renewal is shared: a refreshed grant is written to the request runtime, the live
        # configuration and the vault together, one refresh at a time per process, and a
        # copy another thread or pwn process already renewed is adopted (the vault is
        # re-read when its mtime changed) instead of re-sending the consumed token.
        # A refusal reports the OAuth error code only (HTTP 400, invalid_grant) and how
        # to enroll again; the RN debug log carries `grok oauth refresh ok|refused`.

    openai:
      base_uri: https://api.openai.com/v1   # Built-in routing selects the account backend when OAuth is used.
      key: ~                                # Independent Platform API key; leave unset for an account-only test.
      oauth:
        enroll: false                       # Set true to allow foreground device login if needed.
        client_id: ~                        # Built-in public client; no client_secret needed.
        account_id: ~                       # Optional account/workspace selection for the grant.
        issuer: ~                           # Default: https://auth.openai.com
        token_uri: ~                        # Default: https://auth.openai.com/oauth/token
        bearer_token: ~                     # Cached grant; not a Platform API key.
        refresh_token: ~                    # Rotated on every refresh; renewal is shared across the runtime, live configuration and vault like Grok's.
      model: <model-id>                     # Model id sent on every chat / tool-loop request. See provider docs / API for currently-supported ids.
      system_role_content: 'You are an ethically hacking OpenAI agent.'   # Base system prompt for this engine.
      temp: 1.0                             # Sampling temperature.
      max_prompt_length: 128000             # Soft input-context ceiling (chars) for truncation / chunking.
      max_tokens: 16384                     # Max OUTPUT tokens per response. Mapped to OpenAI wire param `max_completion_tokens`.
      reasoning_effort: ~                   # none | minimal | low | medium | high | xhigh | max (the API's vocabulary). A Codex-catalog-only level
                                            # (`ultra` = max + the Codex client's own delegation) is sent as `max`; a level the API refuses for the
                                            # model is replaced by the nearest accepted one once, remembered, and corrected in the vault.

    anthropic:
      base_uri: https://api.anthropic.com/v1   # Required destination when a Platform access token is selected.
      key: ~                                   # Independent Console API key, used when no Platform token is selected.
      oauth:
        platform_access_token: ~               # Optional short-lived Claude API workspace token. Obtain and renew outside PWN.
      model: <model-id>                        # Model id sent on every chat / tool-loop request. See provider docs / API for currently-supported ids.
      system_role_content: 'You are an ethically hacking Anthropic agent.'   # Base system prompt for this engine.
      temp: 1.0                                # Sampling temperature.
      max_tokens: 8192                         # Max OUTPUT tokens per response. Raise if tool-call JSON truncates.
      max_prompt_length: 200000                # Soft input-context ceiling (chars) for truncation / chunking.

    gemini:
      base_uri: https://generativelanguage.googleapis.com/v1beta   # Google Generative Language API base URL.
      key: ~                                   # Gemini API key; required for noncatalog calls.
      oauth:                                   # Optional desktop grant for get_models / get_model only.
        enroll: false                          # Set true for foreground consent with your own Desktop app client.
        client_id: ~                           # From your Google Cloud project with the Generative Language API enabled.
        client_secret: ~                       # Matching Desktop app client secret, not a Workspace credential.
        quota_project: ~                       # Optional project ID sent as x-goog-user-project on OAuth catalog reads.
        bearer_token: ~                        # These three fields are filled by a successful grant.
        refresh_token: ~
        expires_at: ~
      model: <model-id>                        # Model id sent on every chat / tool-loop request. See provider docs / API for currently-supported ids.
      system_role_content: 'You are an ethically hacking Gemini agent.'   # Base system prompt for this engine.
      temp: 1.0                                # Sampling temperature.
      max_prompt_length: 1000000               # Soft input-context ceiling (chars) - Gemini supports very large contexts.

    ollama:
      base_uri: http://127.0.0.1:11434         # Stock local default; use https://ollama.com for direct cloud access.
      key: ~                                   # No key for stock local. Direct cloud requires an Ollama API key; a protected proxy needs its own key.
      model: <local-model-tag>                 # Local model tag exactly as `ollama list` shows it.
      embed_model: nomic-embed-text            # Embedding model for PWN::AI::Memory::Index (relevance-ranked MEMORY). Must be pulled locally.
      system_role_content: 'You are an ethically hacking Ollama agent.'   # Base system prompt for this engine.
      temp: 1.0                                # Sampling temperature (used on the FINAL text-only turn - tool-bearing turns are pinned low for deterministic routing).
      tool_temp: 0.1                           # Lower temperature on tool-bearing turns for stable routing.
      num_ctx: 32768                           # Context window passed to /api/chat options.num_ctx. Ollama's default (2048) is too small for the pwn-ai system prompt.
      num_predict: 4096                        # Decode-length cap so a thinking model cannot stream forever.
      keep_alive: 30m                          # How long ollama keeps the model resident between iterations (avoids reload latency mid-turn).
      result_max: 4000                         # Tool-result cap for local models (frontier keeps Result::DEFAULT_MAX).
      prompt_budget:                           # Per-block caps applied by PromptBuilder.budget so a small model spends attention on the request, not the harness.
        memory: 6                              # Max MEMORY entries injected (relevance-ranked via PWN::AI::Memory::Index when available).
        metrics: 3                             # Max TOOL EFFECTIVENESS rows.
        mistakes: 3                            # Max KNOWN MISTAKES / FIXES rows.
        learning: 2                            # Max recent LEARNING outcomes shown.
        extro: false                           # Gate the (heaviest) EXTROSPECTION block entirely for local models.
      max_prompt_length: 32000                 # Soft input-context ceiling (chars) - tune per local model's real context window.

    openwebui:
      base_uri: https://openwebui.local        # REQUIRED - Open WebUI gateway (separate provider from ollama).
      key: ~                                   # Gateway API key or JWT; required outside catalog reads.
      oauth:                                   # Exchanged session for get_models and get_model only.
        enroll: false                          # Set true only with admin-confirmed exchange and explicit client trust.
        provider: ~                            # Gateway's configured identity-provider ID, not a client ID or a URL.
        bearer_token: ~                        # Returned gateway session, never the upstream IdP token.
        expires_at: ~                          # Gateway-issued finite future expiry (Unix seconds).
        gateway_uri: ~                         # Saved binding to the exact HTTPS gateway, including any base path.
      model: <model-id-or-tag>                 # Model id / tag Open WebUI exposes.
      embed_model: nomic-embed-text            # Used when a direct ollama embed_model is unset.
      system_role_content: 'You are an ethically hacking Open WebUI agent.'
      temp: 1.0
      tool_temp: 0.1
      num_ctx: 32768
      num_predict: 4096
      keep_alive: 30m
      result_max: 4000
      prompt_budget: { memory: 6, metrics: 3, mistakes: 3, learning: 2, extro: false }
      max_prompt_length: 32000

  reflect_engine: ~                # Teacher-student reflection: EXECUTE on ai.active, but write durable lessons via THIS engine (nil = same as active). Lets a local model act while a frontier model authors the Memory :lesson entries it reads back.

  agent:
    native_tools: true             # Use provider-native tool_calls / function-calling. false → legacy text-parsed tool protocol.
    max_iters: 777                 # Advisory / Swarm. Loop.run does not abort on this cap.
    task_summary: true             # Goal row on submit + TASK rows rendered from the Progress ledger. false disables both.
    task_summary_llm: true         # LLM task decompose for the Policy plan (default on). false = enumerated steps only. Never used for the Goal row.
    max_depth: 3                   # Recursion guard: how many levels deep agent_ask/agent_debate sub-agents may spawn sub-agents.
    auto_introspect: true          # Run Learning::Learning.auto_introspect (outcome logging + lesson mining) after every final answer.
    auto_extrospect: true          # Ambient baseline after every final answer (host/repo/env ONLY - never launches burpsuite/zaproxy/msf/gqrx). Sense tools stay on-demand.
    defer_introspect: true         # Run auto_introspect on a background thread AFTER the user-visible reply (default on). Specs/cron stay inline.
    prompt_cache: true             # Engine-native prefix cache. Anthropic cache_control, OpenAI prompt_cache_key, Grok x-grok-conv-id, Gemini systemInstruction split. Ollama / Open WebUI have none.
    mission_ledger: true           # One JSON row per top-level MISSION CONTROL request in ~/.pwn/logs/mission_metrics.jsonl (Metrics.record_mission). false disables the ledger.
    mission_priors: true           # Inject the MISSION PRIORS block (cost / proven tools of host-verified completions of this request class) into act/recon prompts once 3 completions exist.
    shell_bash: false              # true -> run shell via bash -lc. Default is /bin/sh.
    plan_first: ~                  # Plan-then-act pre-pass before the first tool (TUI outline + p(success) only, never the model wire). nil/false = off; true = pay one full-context hop..
    tool_router: ~                 # Dynamic tool-set slimming. nil = auto (true for ollama / openwebui).
    skill_rag:                     # TASK SKILLS retrieval (schema 25): skills under ~/.pwn/skills that match the request ride in the prompt.
      enabled: true                # false = no retrieval; skills_recall / skill_view stay available on demand.
      top_k: ~                     # Procedure skills per request. nil = engine default (3; 2 for ollama / openwebui).
      module_k: ~                  # PWN module cards per request. nil = engine default (2; 1 for ollama / openwebui).
      budget_bytes: ~              # Bytes for the whole block. nil = engine default (20000; 6000 for ollama / openwebui).
    tool_preference:               # Same order as CORE_TOOLS: memory_recall, session_recall, skills_recall, pwn_eval, shell, mistakes_record, mistakes_resolve, learning_note_outcome, memory_remember, skills_update. Current session is injected separately.
      - memory_recall
      - session_recall
      - skills_recall
      - pwn_eval
      - shell
      - mistakes_record
      - mistakes_resolve
      - learning_note_outcome
      - memory_remember
      - skills_update
    escalation_persona: escalator  # Swarm persona for a 3-line corrective hint after enough in-turn failures. nil = disabled.
    local_introspect: failure_only # End-of-turn auto_introspect policy for local engines: always | failure_only | every_n.
    policy: true                   # Live tabular Q / REINFORCE. Advisory only; never replaces TaskSummarizer / plan_first. false disables.
    skill_review: recommend        # SkillReview mode after introspection: off | recommend | auto-safe. A routine success never creates a skill.
    toolsets: ~                    # Allow-list of toolsets exposed to the agent. nil = all. Valid: cron, curriculum, extrospection, http, learning, manifest, mcp, memory, metrics, policy, pwn, reward, sessions, skills, swarm, terminal.
    extrospection:
      web:
        anchors:                   # URLs the headless browser fingerprints on extro_snapshot(sections:[:web]). Alias: web_anchors.
          - https://nvd.nist.gov
          - https://www.exploit-db.com
        proxy: ~                   # Upstream proxy for TransparentBrowser during probe_web/verify/watch (e.g. 'tor', http://127.0.0.1:8080).
        max_anchors: 8             # Cap on how many anchors are rendered per snapshot (protects run time).
        per_page_timeout: 15       # Seconds before a single page render is abandoned and recorded as unreachable.
        screenshot: false          # Persist a PNG per anchor to ~/.pwn/extrospection/web/ (disk-heavy; off by default).
        allow_targets: false       # true → also merge top-level `targets:` into anchors (opt-in - off so in-scope hosts aren't touched unprompted).
      rf:
        host: 127.0.0.1            # GQRX remote-control host for extro_rf_tune.
        port: 7356                 # GQRX remote-control port.
        settle_secs: 8             # Seconds to sample RDS after tuning (max 30).
        ttl: 300                   # Observation TTL for :rf (songs change - keep short).
      osint:
        ttl: 86400                 # Observation TTL for :osint (default 1 day).
        proxy: ~                   # Optional upstream proxy for OSINT HTTP feeds.
        api_keys:                  # Per-feed API keys (all optional; keyed feeds return {skipped:} when absent). ENV fallbacks also honored.
          shodan: ...              #   ← SHODAN_API_KEY
          hunter: ...              #   ← HUNTER_API_KEY
          abuseipdb: ...           #   ← ABUSEIPDB_API_KEY
          virustotal: ...          #   ← VIRUSTOTAL_API_KEY / VT_API_KEY
          greynoise: ...           #   ← GREYNOISE_API_KEY
          haveibeenpwned: ...      #   ← HIBP_API_KEY
          securitytrails: ...      #   ← SECURITYTRAILS_API_KEY
          steam: ...               #   ← STEAM_API_KEY
        social:
          sites_file: etc/osint/social_sites.json   # Vendored sherlock-derived presence list used by :social_sweep. Override to extend.
          max_threads: 16          # Concurrent presence checks in :social_sweep.
          max_sites: 120           # Hard cap on sites read from sites_file.
          timeout: 6               # Per-site HTTP timeout (seconds).
          mastodon_instance: mastodon.social         # Default Fediverse instance for a bare @handle.
        bridges:
          timeout: 120             # Per local-tool wall clock (seconds) for theHarvester/amass/spiderfoot/recon-ng.
          theharvester_sources: anubis,crtsh,hackertarget,otx,rapiddns,urlscan,certspotter,dnsdumpster,duckduckgo
          spiderfoot_modules: sfp_dnsresolve,sfp_crt,sfp_hackertarget,sfp_dnsdumpster,sfp_wayback,sfp_social
          amass_passive: true      # false → active enum (touches target DNS - OPSEC).

  memory:
    enabled: true                  # Reserve - persistent-memory subsystem on/off (currently always active; future gate).
    provider: file                 # Storage backend for PWN::AI::Memory: file (~/.pwn/memory.json). `sqlite` reserved.
  sessions:
    enabled: true                  # Reserve - transcript recording on/off (currently always active; future gate).
    provider: jsonl                # Transcript format under ~/.pwn/sessions/ (one .jsonl per session).
  cron:
    enabled: true                  # Reserve - scheduled-job subsystem on/off (currently always active; future gate).
    provider: yaml                 # Job store format for PWN::AI::Cron (~/.pwn/cron/jobs.yml).

runtime:
  repl:
    asm:                           # `pwn-asm` inline assembler / disassembler.
      arch: x86_64                 # Target architecture. Default: PWN::Runtime::DetectOS.arch.
      endian: little               # little | big. Default: PWN::Runtime::DetectOS.endian.
      theme: { prompt: white, marker: green, input: yellow, splat: yellow }   # pwn-asm colors (schema 23 defaults).
    mesh:                          # `pwn-mesh` Meshtastic REPL (formerly plugins.meshtastic).
      admin_key: ...                   # Public key authorised to send admin messages to mesh nodes via `pwn-mesh`.
      transport: auto                  # auto | serial | bluetooth | tcp | mqtt — `auto` probes serial → bluetooth → tcp → mqtt; `/transport` pins one.
      dispatch_to_pwn_ai: false        # `/toggle-dispatch-to-pwn-ai` — encrypted + ai_whitelist + `@ai` prefix → pwn-ai via Env ai.active; DMs if the channel is on ai_whitelist.
      ai_whitelist: []                 # Channel names pwn-ai may answer on (e.g. LongFast). Empty = none.
      serial:
        port: /dev/ttyACM0           # Serial device path (`Meshtastic::Serial.connect` block_dev).
        baud: 115200                 # Serial baud rate.
        bits: 8                      # Serial data bits (`data_bits`).
        stop: 1                      # Serial stop bits (`stop_bits`).
        parity: none                 # Serial parity (none | even | odd).
      bluetooth:
        address: AA:BB:CC:DD:EE:FF   # BLE MAC/address for `Meshtastic::Bluetooth.connect`.
      tcp:
        host: 127.0.0.1              # IP/hostname for `Meshtastic::TCP.connect`.
        port: 4403                   # TCP port for a Meshtastic node (default 4403).
      mqtt:
        host: mqtt.meshtastic.org    # MQTT broker hostname for Meshtastic-over-MQTT.
        port: 1883                   # MQTT broker port (8883 for TLS).
        tls: false                   # Use TLS to the MQTT broker.
        user: meshdev                # MQTT username (public Meshtastic broker default shown).
        pass: large4cats             # MQTT password (public Meshtastic broker default shown). Redacted.
        client_id:                   # Optional MQTT client id (`Meshtastic::MQTT.connect`).
        keep_alive: 60               # Optional MQTT keep-alive seconds.
        ack_timeout: 5               # Optional MQTT ack timeout seconds.
      channel:
        active: LongFast             # Which named channel block below `pwn-mesh` uses for TX/RX.
        LongFast:                    # Channel definition - name is arbitrary, referenced by `active:` above.
          psk: 'AQ=='                # Channel pre-shared key (base64). 'AQ==' = Meshtastic default public key. Redacted.
          region: US/UT              # Opaque MQTT topic prefix, NOT a firmware regulatory-band selector.
          topic: 2/e/#               # MQTT topic filter to subscribe/publish for this channel.
          channel_num: 8             # Legacy channel metadata, NOT a radio slot.
          radio_index: 0            # Explicit enabled radio slot when needed; verify device configuration.
          from: '!deadbeef'          # Sender node id used on outbound packets. Optional - defaults to !<mqtt client_id>.
          short_name:                # Optional display name for that from node. When set, it replaces the last four bytes of from.
        PWN:                         # Example second (private) channel definition.
          psk: ...                     # Private channel pre-shared key (base64). Redacted.
          region: US/UT              # Opaque MQTT topic prefix for this channel.
          topic: 2/e/PWN/#           # MQTT topic filter for this channel.
          channel_num: 99            # Legacy metadata; use radio_index for an explicit enabled device slot.
      theme:                       # pwn-mesh TUI colors (schema 23/24 defaults). local / peer color RX lines by sender.
        border: cyan
        title: cyan
        header: cyan
        compose: cyan
        selection: cyan
        status: green
        category: white
        value: white
        notice: cyan
        footer: white
        warning: red
        local: green               # Lines sent by this node.
        peer: yellow               # Lines received from other nodes.
    aiconsole:
      theme:                       # pwn-ai curses console colors (formerly ai.tui.theme). See pwn-ai-Agent.md for the role table.
        border: black
        title: red
        operator: red
        request: white
        assistant: white
        task: green
        tool: cyan
        result: yellow
        notice: cyan
        warning: red
        category: yellow
        value: white
        composer: white
        header: white
        footer: white
        prompt: red
        selection: red
        status: yellow

blockchain:
  btc:                             # formerly plugins.blockchain.bitcoin
    rpc_host: localhost            # bitcoind JSON-RPC host for PWN::Blockchain::BTC.
    rpc_port: 8332                 # bitcoind JSON-RPC port.
    rpc_user: ...                  # bitcoind RPC username (rpcauth / rpcuser in bitcoin.conf).
    rpc_pass: ...                  # bitcoind RPC password. Redacted in PWN::Config::Env::Redacted.

recon:
  hunter:
    api_key: ...                   # hunter.how API key - passed as api_key: to PWN::Recon::Hunter.search.
  shodan:
    api_key: ...                   # Shodan API key - PWN::Recon::Shodan.* and the extro_osint shodan feed. Redacted.

triage:
  jiradatacenter:                  # formerly plugins.jira_data_center
    base_uri: https://jira.company.com/rest/api/latest   # Jira Data Center REST base URL.
    token: ...                     # Jira Personal Access Token for PWN::Triage::JiraDataCenter. Redacted.

bounty:
  hackerone:                       # PWN::Bounty::HackerOne Hacker API (ENV HACKERONE_USERNAME / HACKERONE_API_TOKEN also honored).
    username: ...                  # HackerOne username.
    api_key: ...                   # HackerOne API token (`token:` is accepted as an alias). Redacted.

scm:
  github:
    personal_access_token: ...     # PWN::SCM::Github REST calls (`ghp_...`). Redacted.

cloud:
  gcp:
    googleworkspace:               # PWN::Cloud::GCP::GoogleWorkspace loopback OAuth (formerly plugins.google_workspace).
      oauth:
        client_id: ...             # Google Cloud OAuth 2.0 client id (Desktop app).
        client_secret: ...         # Matching client secret. Redacted.
        refresh_token: ~           # Durable refresh token; filled by a successful consent.
        bearer_token: ~            # Short-lived access token; auto-refreshed.
        expires_at: ~              # Unix epoch seconds when bearer_token expires.
        redirect_uri: ~            # Loopback listener (default http://127.0.0.1:<ephemeral>).
        scope: ~                   # Optional space-delimited scope override.
        services: ~                # email,calendar,drive,docs,sheets or all.

engagement:
  enforce: block                   # PWN::Engagement scope check for scans and pwn-ai tools: block (default) or off. Hosts outside an active engagement's scope are refused unless off.

targets:                           # Optional - engagement-scope URLs/hosts. Merged into :web snapshot anchors
  - https://target.example.com     #   ONLY when ai.agent.extrospection.web.allow_targets: true.
```

---

## Reading / writing at runtime

```ruby
PWN::Config::Env[:ai][:active]                          # => :grok
PWN::Config::Env.dig(:ai, :agent, :max_iters)           # => 777
PWN::Config::Env.dig(:ai, :providers, :grok, :model)      # active engine settings live under ai.providers
PWN::Config::Env::Redacted[:ai][:providers][:grok][:key]  # => ">>> REDACTED >>> ..."

# Edit + re-encrypt + reload without leaving the REPL:
pwn-vault

# Force a reload from disk (e.g. after pwn-vault in another shell):
PWN::Config::Mgmt.refresh_env
```

---

## Full key reference

The Consumed by column includes private implementation helpers (for example
Loop `plan_first`/`escalate` and Extrospection probes), not only public APIs.
Use module `.help` for callable entry points. This annotated example is not a
verbatim copy of every runtime default; the installed `PWN::Config::Mgmt.env_template`
is the default schema, and migrations preserve existing operator values.


### `ai` - AI engines & agent loop

| Key path | Type | Default | Consumed by | Purpose |
|---|---|---|---|---|
| `ai.active` | String | `grok` | `PWN::Config::Mgmt.refresh_env`, `PWN::AI::Agent::Loop`, `PWN::Runtime::REPL`, `PWN::AI::Cron` | Which AI engine backs `pwn-ai`. One of `openai` · `anthropic` · `grok` · `gemini` · `ollama` · `openwebui`. |
| `ai.module_reflection` | Boolean | `false` | `PWN::AI::Agent::Learning::Reflect`, `PWN::SAST::*`, `PWN::Scan::BurpSuite` | Master gate for LLM-driven self-analysis (SAST triage, Burp finding enrichment, `Learning.llm_reflect`). |
| `ai.sandbox` | String | `off` | `PWN::AI::Sandbox` | pwn-ai capability sandbox for `shell` / `pwn_eval`: `off`, `permissive` or `strict` (isolated workers, Landlock on Linux). Formerly top-level `ai_sandbox`. See [Capability Broker Sandbox](Capability-Broker-Sandbox.md). |
| `ai.router.<route>.{engine,model,fallbacks,allow_frontier}` | Hash | `summarize`, `plan`, `exploit_dev`, `triage` default to `ollama` with `openwebui` / `openai` fallbacks | `PWN::AI::Router` | Per-purpose engine routing for side work; `ai.agent.model_routes.<route>` (also `judge`, `act`, `sensitive`) pins a model id. Formerly top-level `ai_router` / `model_routes`. |
| `ai.providers.<engine>` | Hash | one mapping per engine | every provider adapter, `PWN::Runtime::REPL.pwn_ai_provider_config` | The engine's settings and credentials. `/model <engine>` sets `ai.active` and reads this slot; a legacy `ai.<engine>` mapping is hoisted into `providers` on first use and relocated by schema 19. |
| `ai.providers.<engine>.base_uri` | String | provider default | Provider adapter | Send credentials only to their intended endpoint. Stock `ollama` defaults to `http://127.0.0.1:11434`. `openwebui` requires its gateway URL. Anthropic and Gemini Platform/catalog bearers require their official API bases. |
| `ai.providers.<engine>.key` | String | - | Provider adapter | Independent provider API key (or an Open WebUI gateway JWT). Stock local Ollama needs none; direct Ollama cloud access requires one. A foreground terminal may prompt for a missing API key; a missing key is never consent to enroll. |
| `ai.providers.<engine>.model` | String | provider default | `PWN::AI::Providers::<Engine>.chat` | Model id sent on every request. Use whatever id the provider / `ollama list` currently exposes - PWN never hard-codes a specific model. |
| `ai.providers.<engine>.system_role_content` | String | ethical-hacker persona | `PWN::AI::Agent::PromptBuilder`, `PWN::Runtime::REPL` | Base system prompt prepended to MEMORY / SKILLS / LEARNING / EXTROSPECTION blocks. |
| `ai.providers.<engine>.temp` | Float | `1.0` | `PWN::AI::Providers::<Engine>.chat` | Sampling temperature. |
| `ai.providers.<engine>.max_prompt_length` | Integer | per-engine | `PWN::AI::Providers::<Engine>`, `PWN::Runtime::REPL` | Soft input-context ceiling used for prompt truncation / chunking. |
| `ai.providers.anthropic.max_tokens` | Integer | `8192` | `PWN::AI::Providers::Anthropic.chat_with_tools` | Max **output** tokens per response. Raise if tool-call JSON truncates. |
| `ai.providers.openai.max_tokens` | Integer | `16384` | `PWN::AI::Providers::OpenAI.chat` | Max **output** tokens per response. Mapped to OpenAI's wire param `max_completion_tokens` (legacy env key `max_completion_tokens` still accepted). |
| `ai.providers.ollama.embed_model` | String | provider default | `PWN::AI::Memory::Index` | Local embedding model tag used to build `~/.pwn/memory.idx` for **relevance-ranked** MEMORY injection. Falls back to substring recall when unset / unreachable. |
| `ai.providers.ollama.num_ctx` | Integer | `32768` | `PWN::AI::Providers::Ollama.chat_with_tools` | Context window sent as `options.num_ctx` on the native `/api/chat` call. Ollama's own default (2048) truncates the pwn-ai system prompt. |
| `ai.providers.ollama.keep_alive` | String | `30m` | `PWN::AI::Providers::Ollama.chat_with_tools` | How long the model stays resident in ollama between iterations of a single turn. |
| `ai.providers.ollama.num_predict` | Integer | `4096` | `PWN::AI::Providers::Ollama.chat_with_tools` | Decode-length cap so a thinking model cannot stream forever. |
| `ai.providers.ollama.tool_temp` | Float | `0.1` | `PWN::AI::Providers::Ollama.chat_with_tools` | Sampling temperature on tool-bearing turns (final text-only turn uses `temp`). |
| `ai.providers.ollama.result_max` | Integer | `4000` | `PWN::AI::Agent::Result` | Tool-result cap for local models. |
| `ai.providers.openwebui.*` | Hash | gateway `base_uri` required | `PWN::AI::Providers::OpenWebUI` | Sampling settings resemble Ollama's, but authentication is separate. Only `get_models` and `get_model` use an exchanged session. Other calls use a gateway API key/JWT. |
| `ai.providers.ollama.prompt_budget` | Hash | `{memory:6, metrics:3, mistakes:3, learning:2, extro:false}` | `PWN::AI::Agent::PromptBuilder.budget` | Per-block caps on injected context so a small local model spends its attention on the request, not the harness. Any engine may set this. |
| `ai.reflect_engine` / `ai.reflect_model` | Symbol \| `nil` | `nil` (= `ai.active`) | `PWN::AI::Agent::Learning::Reflect.on`, `Learning.reflect` | **Teacher-student** override: run the task on `ai.active`, but generate durable lessons via *this* engine. Lets a local model execute while a frontier model writes the Memory it reads back. |
| `ai.providers.openai.oauth.enroll`, `ai.providers.grok.oauth.enroll` | Boolean | `false` | OpenAI, Grok | `true` permits an interactive device grant when no usable saved bearer or refresh is available. `oauth: true` is shorthand. The config loader does not enroll. |
| `ai.providers.openai.oauth`, `ai.providers.grok.oauth` | Hash | see example | OpenAI, Grok | `bearer_token` / `refresh_token` cache an account grant; `expires_at` may be recorded when issued. `client_id` selects a public client, not a billing account or consent. |
| `ai.providers.openai.oauth.account_id`, `ai.providers.openai.oauth.issuer`, `ai.providers.openai.oauth.token_uri` | String | see example | `PWN::AI::Providers::OpenAI` | Optional account selection and OAuth endpoints; leave endpoint defaults for ordinary account sign-in. |
| `ai.providers.grok.oauth.scope`, `ai.providers.grok.oauth.token_uri` | String | see example | `PWN::AI::Providers::Grok` | Scopes requested for the device grant and HTTPS token endpoint. The grant does not use a client secret. |
| `ai.providers.anthropic.oauth.platform_access_token` | String | unset | `PWN::AI::Providers::Anthropic` | Externally obtained Claude API access token, sent as a bearer to the official API; takes priority over `key:`. No subscription enrollment, refresh or migration of old client grants. |
| `ai.providers.gemini.oauth.enroll`, `ai.providers.gemini.oauth.client_id`, `ai.providers.gemini.oauth.client_secret` | Boolean; strings | `false`; unset | `PWN::AI::Providers::Gemini` | Explicit consent uses your own Desktop app and the fixed `https://www.googleapis.com/auth/generative-language.retriever` scope. No `scope:` override or Workspace/client imports. |
| `ai.providers.gemini.oauth.quota_project` | String | unset | `PWN::AI::Providers::Gemini` | Optional quota project for the catalog. `bearer_token`, `refresh_token` and `expires_at` in the same mapping hold the grant; other calls do not use it. |
| `ai.providers.openwebui.oauth.enroll`, `ai.providers.openwebui.oauth.provider` | Boolean; string | `false`; unset | `PWN::AI::Providers::OpenWebUI` | Set both only for an authorized exchange over direct TLS. The gateway administrator must have enabled exchange and explicitly trusted the OAuth client. An IdP label alone does not request sign-in. |
| `ai.providers.openwebui.oauth.bearer_token`, `ai.providers.openwebui.oauth.expires_at`, `ai.providers.openwebui.oauth.gateway_uri` | String; integer; string | unset | `PWN::AI::Providers::OpenWebUI` catalog reads | Cached gateway-issued session, finite expiry and bound gateway URI. Do not populate them with an upstream IdP token. A denied exchange, expired session or MFA challenge does not fall back to `key:`. |

### `ai.agent` - pwn-ai autonomous loop

| Key path | Type | Default | Consumed by | Purpose |
|---|---|---|---|---|
| `ai.agent.native_tools` | Boolean | `true` | `PWN::Runtime::REPL` (`pwn-ai` cmd) | Use provider-native `tool_calls` / function-calling. `false` falls back to the legacy text-parsed tool protocol. |
| `ai.agent.max_iters` | Integer | `777` | `PWN::AI::Agent::Swarm` | Advisory. `Loop.run` does not abort a live goal on this counter. |
| `ai.agent.task_summary` | Boolean | `true` | `PWN::AI::Agent::TaskSummarizer`, `Progress`, `Loop` | Master switch for the Goal row (`emit_plan!`) and the TASK rows (`Progress.task_line`). |
| `ai.agent.task_summary_llm` | Boolean \| `nil` | `nil` (on) | `TaskSummarizer.llm_plan_enabled?` | LLM task decomposition for the plan the Policy scores. `false` keeps only steps the operator numbered (tests / air-gap). The Goal row never calls it. |
| `ai.agent.max_depth` | Integer | `3` | `PWN::AI::Agent::Swarm` | Recursion guard for `agent_ask` / `agent_debate` sub-agents spawning sub-agents. |
| `ai.agent.auto_introspect` | Boolean | `true` | `PWN::AI::Agent::Learning::Learning.auto_introspect` | Run outcome logging + lesson mining after every final answer. Toggle live via `learning_auto_introspect_toggle`. |
| `ai.agent.auto_extrospect` | Boolean | `true` | `PWN::AI::Agent::Extrospection.auto_extrospect` | Ambient baseline after every final answer (`AUTO_SECTIONS` = host/repo/env only; never spawns GUI/JVM tools). Sense tools (`intel`/`verify`/`watch`/`rf_tune`/`observe`) stay on-demand. Toggle live via `extro_auto_toggle`. |
| `ai.agent.toolsets` | Array\<String\> \| `nil` | `nil` (all) | `bin/pwn`, `PWN::Runtime::REPL`, `PWN::AI::Agent::Registry` | Allow-list of toolsets exposed to the agent. Valid: `cron`, `curriculum`, `extrospection`, `http`, `manifest`, `mcp`, `learning`, `memory`, `metrics`, `policy`, `pwn`, `reward`, `sessions`, `skills`, `swarm`, `terminal`. |
| `ai.agent.shell_bash` | Boolean | `false` | `PWN::AI::Agent::ToolGuard.shell_bash?` | When true, `shell` runs via `bash -lc` so bash-only syntax is allowed. Default is POSIX `/bin/sh` and bashisms are rejected with a rewrite hint. |
| `ai.agent.plan_first` | Boolean \| `nil` | `nil` (off on every engine; calibration and hot budgets still force it) | `PWN::AI::Agent::Loop.plan_first` | Plan-then-act pre-pass: one full-context hop before the first tool whose reply feeds the TUI task outline and a p(success) prediction. The plan never reaches the model — the original request stays its only goal — so leave it off unless you want the prediction; the task outline comes from the cheap decomposition call anyway. |
| `ai.agent.tool_router` | Boolean \| `nil` | `nil` (auto: `true` for `ollama` / `openwebui`) | `PWN::AI::Agent::Registry.definitions` | Dynamic tool-set slimming: expose only `Registry::CORE_TOOLS` + the top-K keyword-relevant schemas for *this* request. Ties break on historical `Metrics` success rate, then `ai.agent.tool_preference`. |
| `ai.agent.skill_rag.enabled` | Boolean | `true` | `PWN::AI::Agent::PromptBuilder` → `SkillLoader.load` | Retrieval-augmented skills (schema 25): every SKILL.md under `~/.pwn/skills` (domain skills and `pwn/` module cards) is ranked against the original request (lexical BM25, negated clauses dropped, offensive vocabulary expanded) and the best few ride in the prompt as a `TASK SKILLS` block after the cache breakpoint. Names are written to the mission ledger (`skills_loaded`), so completions and failures reweight the next retrieval. `false` disables the block; `skills_recall` / `skill_view` stay on demand. |
| `ai.agent.skill_rag.top_k` / `module_k` / `budget_bytes` | Integer \| `nil` | `nil` (engine defaults 3 / 2 / 20000; 2 / 1 / 6000 for `ollama` / `openwebui`) | `PWN::AI::Agent::PromptBuilder.budget` | Procedure skills, PWN module cards and total bytes of the `TASK SKILLS` block. Procedure/Pitfalls/Verification sections are kept first when a skill is trimmed; trimmed skills end with a `skills_recall / skill_view <name>` pointer. `ai.providers.<engine>.prompt_budget.skills` overrides the byte budget per engine. |
| `ai.agent.tool_preference` | Array\<String\> | `memory_recall`, `session_recall`, `skills_recall`, `pwn_eval`, `shell`, `mistakes_record`, `mistakes_resolve`, `learning_note_outcome`, `memory_remember`, `skills_update` | `PWN::AI::Agent::Registry.preference_order` / `.rank` / `.apply_preference`, `Policy` | Same order as `CORE_TOOLS`. Current session is injected as RECENT TURNS. Explicit empty list disables preference. |
| `ai.agent.defer_introspect` | Boolean | `true` | `PWN::AI::Agent::TurnFinalizer` | Run `Learning::Learning.auto_introspect` on a background thread after the user-visible reply. Specs and cron stay inline. |
| `ai.agent.prompt_cache` | Boolean | `true` | `PWN::AI::Agent::PromptCache` | Engine-native prefix cache. Anthropic uses `cache_control`; OpenAI uses `prompt_cache_key`; Grok uses `x-grok-conv-id`; Gemini splits `systemInstruction`. Ollama and Open WebUI have no native prefix-cache field. |
| `ai.agent.mission_ledger` | Boolean | `true` | `PWN::AI::Agent::Loop.run` → `Metrics.mission_begin!` / `mission_close!` | Append one JSON row per top-level MISSION CONTROL request to `~/.pwn/logs/mission_metrics.jsonl` (elapsed, hops, tool calls, tokens, tools, status, host-verified success). Nested critic / Swarm loops add to the parent's counters. |
| `ai.agent.mission_priors` | Boolean | `true` | `PWN::AI::Agent::PromptBuilder` → `Metrics.mission_priors` | Inject the `MISSION PRIORS` block (typical cost, proven tools, weakest tool of this request class) into act/recon prompts once 3 host-verified completions exist. Advisory evidence, uncached. |
| `ai.agent.skill_review` | String | `recommend` | `PWN::AI::Agent::SkillReview` | `off`, `recommend` (proposals wait in `/learning inbox`) or `auto-safe` (small verified additions to an existing non-generated skill). |
| `ai.agent.sessions_keep_days` / `artifacts_keep_days` / `max_total_mb` | Integer | `90` / `90` / `512` | `PWN::AI::Sessions::Cleanup` | Retention inputs for the seeded `session_cleanup` coordinator. See [Backup Retention](Backup-Retention.md). |
| `ai.agent.history_keep_tool_pairs` / `history_tool_max_chars` | Integer \| `nil` | `nil` / `nil` (auto: pairs from the engine window — 8 at 100k+, 6 at 24k+, 4 below — and a spilled body sized by `Result.history_tool_max_chars`) | `PWN::AI::Agent::Result.keep_pairs`, `PWN::AI::Agent::Loop.compact_history!` | **Emergency shrink only.** Ordinary hops never drop or rewrite history: `PWN::AI::Agent::Transcript` keeps the message Array append-only and compacts once, with a model-written `CONTEXT SUMMARY`, when the projected prompt reaches `Result.budget_tokens`. These two knobs size the payload that is retried after a provider blip or a 401/403 that judged the whole payload. Hosted engines take their window from `Result::HOSTED_WINDOWS` unless `ai.providers.<engine>.context_window` is set. |
| `ai.agent.artifact_max_tokens` | Integer \| `nil` | `nil` (auto: `Result.evidence_limit` — a quarter of the free window per tool result, 4–64 KB, learned from the provider's prompt token counts) | `PWN::AI::Agent::Result.token_limit` | Bytes one tool result keeps inline before it is saved whole as an artifact (head, tail, line count and handle shown); also the cap an `artifact_read` page may use (`Result.page_length`). Set it only to force a fixed inline size. |
| `ai.agent.local_introspect` | Symbol | `failure_only` | `PWN::AI::Agent::Learning::Learning.auto_introspect` | End-of-turn introspect policy for local engines: `always` · `failure_only` · `every_n` (with `introspect_every_n`). |
| `ai.agent.escalation_persona` | String \| `nil` | `escalator` | `PWN::AI::Agent::Loop.escalate` -> `Swarm.ask` | Circuit-breaker: once a local model accumulates enough in-turn failures, ask this Swarm persona for a 3-line corrective hint (injected as a synthetic tool result). The local model still authors the final answer so Learning/Metrics stay attributed. |
| `ai.agent.critic` | Boolean \| `nil` | `nil` (auto: on for remote, off for ollama) | `PWN::AI::Agent::Learning::Curriculum.critic` | Tool-armed constitutional self-critic reviews (and may `shell`/`extro_verify`) every final answer before it is returned. |
| `ai.agent.red_team_plan` | Boolean \| `nil` | `nil` (auto: on for remote, off for ollama) | `PWN::AI::Agent::Learning::Curriculum.red_team_plan` | Adversarial review of the `plan_first` numbered plan, grounded in Metrics/Mistakes/`extro_drift` telemetry, before the first dispatch. |
| `ai.agent.counterfactual` | Boolean \| `nil` | `nil` (auto: on for remote, off for ollama) | `PWN::AI::Agent::Learning::Curriculum.counterfactual` | On `[REPEATING]`, fork an alt-persona branch, judge both, and record the `(loser, winner)` DPO preference pair. |
| `ai.agent.hindsight` | Boolean | `true` | `PWN::AI::Agent::Learning::Curriculum.hindsight` | Hindsight Experience Replay - record what a failed trajectory did accomplish as `success: 'soft'`; excluded from hard supervised success export. |
| `ai.agent.policy` | Boolean | `true` | `PWN::AI::Agent::Policy` | Live tabular Q-learning + REINFORCE. Records `(s,a,r,s')` per tool step, trains on `Reward.judge` at episode end, and adds a small Q-advantage term to `Registry.rank`. Advisory only: never replaces TaskSummarizer or plan_first. |
| `ai.agent.reward_llm` | Boolean \| `nil` | `nil` (auto: on for remote, off for ollama) | `PWN::AI::Agent::Learning::Reward.judge` / `.prm` | Use a cheap LLM teacher for outcome/process judges even when `module_reflection` is false. Local ollama stays heuristic unless this is `true`. |
| `ai.agent.reward_model` | String \| `nil` | `nil` | `Reward.judge` / `.prm` | Optional cheaper model id for the ORM/PRM chat. Falls back to `ai.reflect_model`, then the active engine default. |
| `ai.agent.reward_llm_timeout` | Integer | `12` | `Reward.judge` / `.prm` | Seconds for the cheap ORM chat (clamped 2..30). Fail fast to the overlap heuristic rather than a 900s hang. |
| `ai.agent.verify_as_reward` | Boolean \| `nil` | `nil` (auto: ~10% local / always frontier when a claim matches) | `PWN::AI::Agent::Learning::Reward.verify_as_reward` | Ground the LLM judge score by browser-verifying any checkable claim in the final via `extro_verify`; refutation can cap the judge; one confirmed claim cannot establish whole-request completion. |
| `ai.agent.extrospection.web.anchors` | Array\<String\> | `DEFAULT_WEB_ANCHORS` | `PWN::AI::Agent::Extrospection.probe_web` | URLs the headless browser fingerprints on `extro_snapshot(sections:[:web])`. Alias: `web_anchors`. |
| `ai.agent.extrospection.web.proxy` | String | - | `Extrospection.probe_web` / `.verify` / `.watch` | Upstream proxy for `PWN::HTTP::TransparentBrowser` (e.g. `tor`, `http://127.0.0.1:8080`). |
| `ai.agent.extrospection.web.max_anchors` | Integer | `8` | `Extrospection.probe_web` | Cap on anchors rendered per snapshot. |
| `ai.agent.extrospection.web.per_page_timeout` | Integer | `15` | `Extrospection` (headless browser) | Seconds before a page render is abandoned. |
| `ai.agent.extrospection.web.screenshot` | Boolean | `false` | `Extrospection.probe_web` / `.watch` | Persist a PNG per anchor to `~/.pwn/extrospection/web/`. |
| `ai.agent.extrospection.web.allow_targets` | Boolean | `false` | `Extrospection.web_anchors` | Merge top-level `targets:` into the anchor list (opt-in - off by default to avoid touching in-scope hosts unprompted). |
| `ai.agent.extrospection.rf.host` | String | `127.0.0.1` | `Extrospection.rf_tune` | GQRX remote-control host for the RF sense organ. |
| `ai.agent.extrospection.rf.port` | Integer | `7356` | `Extrospection.rf_tune` | GQRX remote-control port. |
| `ai.agent.extrospection.rf.settle_secs` | Integer | `8` | `Extrospection.rf_tune` | Seconds to sample RDS after tuning (capped at 30). |
| `ai.agent.extrospection.rf.ttl` | Integer | `300` | `Extrospection.rf_tune` | TTL (seconds) for `:rf` observations written by `extro_rf_tune` (ephemeral radio content). |
| `ai.agent.extrospection.osint.ttl` | Integer | `86400` | `Extrospection.osint` | TTL (seconds) for `:osint` observations written by `extro_osint`. |
| `ai.agent.extrospection.osint.proxy` | String | - | `Extrospection.osint` | Optional upstream proxy for OSINT HTTP feeds. |
| `ai.agent.extrospection.osint.api_keys.<feed>` | String | - | `Extrospection.osint_api_keys` | Per-feed API keys for keyed OSINT sources: `shodan`, `hunter`, `abuseipdb`, `virustotal`, `greynoise`, `haveibeenpwned`, `securitytrails`, `steam`. Keyed feeds return `{skipped:}` when absent. ENV fallbacks (`SHODAN_API_KEY`, `HUNTER_API_KEY`, `ABUSEIPDB_API_KEY`, `VIRUSTOTAL_API_KEY`/`VT_API_KEY`, `GREYNOISE_API_KEY`, `HIBP_API_KEY`, `SECURITYTRAILS_API_KEY`, `STEAM_API_KEY`) also honored. Redacted. |
| `ai.agent.extrospection.osint.social.sites_file` | Path | `etc/osint/social_sites.json` | `Extrospection.osint_social_sweep` | JSON of `{sites:{Name:{url:"...{u}...",absent_status:[404],absent_body:[...],head:bool}}}` used by the `:social_sweep` presence check. Vendored subset of sherlock-project (MIT). Override to add/remove platforms. |
| `ai.agent.extrospection.osint.social.max_threads` | Integer | `16` | `Extrospection.osint_social_sweep` | Concurrency for the presence sweep (`Concurrent::FixedThreadPool`). |
| `ai.agent.extrospection.osint.social.max_sites` | Integer | `120` | `Extrospection.osint_social_sweep` | Hard cap on sites loaded from `sites_file`. |
| `ai.agent.extrospection.osint.social.timeout` | Integer | `6` | `Extrospection` social feeds | Per-site / per-profile HTTP timeout (seconds). |
| `ai.agent.extrospection.osint.social.mastodon_instance` | String | `mastodon.social` | `Extrospection.osint_mastodon` | Default Fediverse instance when a bare `@handle` (no `@instance`) is queried. |
| `ai.agent.extrospection.osint.bridges.timeout` | Integer | `120` | `Extrospection` bridge feeds | Per local-tool wall clock for `:theharvester` / `:amass` / `:spiderfoot` / `:reconng`. |
| `ai.agent.extrospection.osint.bridges.theharvester_sources` | String | passive set | `Extrospection.osint_theharvester` | Comma-separated `-b` sources passed to theHarvester. |
| `ai.agent.extrospection.osint.bridges.spiderfoot_modules` | String | passive set | `Extrospection.osint_spiderfoot` | Comma-separated `-m` modules for the headless SpiderFoot CLI (`-o json -q`; web UI never launched). |
| `ai.agent.extrospection.osint.bridges.amass_passive` | Boolean | `true` | `Extrospection.osint_amass` | `false` → active enumeration (touches target DNS - OPSEC-sensitive). |

### Module keys - credentials & wiring

There is no `plugins` mapping any more. Each module reads the path that matches
its constant with `PWN::` dropped (`PWN::Config::Mgmt.align_namespaces!` moves the
old `plugins.*` keys there during `pwn setup --migrate --fix`).

| Key path | Type | Default | Consumed by | Purpose |
|---|---|---|---|---|
| `runtime.repl.asm.arch` | String | `DetectOS.arch` | `PWN::Runtime::REPL::ASM` (`pwn-asm`) | Target architecture for the inline assembler / disassembler prompt (`x86_64`, `arm64`, ...). |
| `runtime.repl.asm.endian` | String | `DetectOS.endian` | `PWN::Runtime::REPL::ASM` (`pwn-asm`) | Endianness for the inline assembler (`little` / `big`). |
| `runtime.repl.asm.theme.<role>` | String | `prompt: white`, `marker: green`, `input: yellow`, `splat: yellow` | `PWN::Runtime::REPL::ASM.theme` | Named curses colors for the `pwn-asm` prompt (schema 23). |
| `blockchain.btc.rpc_host` | String | `localhost` | `PWN::Blockchain::BTC` | bitcoind JSON-RPC host. |
| `blockchain.btc.rpc_port` | Integer | `8332` | `PWN::Blockchain::BTC` | bitcoind JSON-RPC port. |
| `blockchain.btc.rpc_user` | String | - | `PWN::Blockchain::BTC` | bitcoind RPC username. |
| `blockchain.btc.rpc_pass` | String | - | `PWN::Blockchain::BTC` | bitcoind RPC password. |
| `recon.hunter.api_key` | String | - | `PWN::Recon::Hunter` | hunter.how API key (passed as `api_key:` to `Hunter.search`). |
| `triage.jiradatacenter.base_uri` | String | - | `PWN::Triage::JiraDataCenter` | Jira DC REST base (e.g. `https://jira.company.com/rest/api/latest`). |
| `triage.jiradatacenter.token` | String | - | `PWN::Triage::JiraDataCenter` | Jira Personal Access Token. |
| `runtime.repl.mesh.admin_key` | String | - | `PWN::Runtime::REPL::Mesh` (`pwn-mesh`) | Public key authorised to send admin messages to mesh nodes. |
| `runtime.repl.mesh.transport` | String | `auto` | `pwn-mesh` | `auto` probes serial → bluetooth → tcp → mqtt. Pin with `/transport <kind>`. |
| `runtime.repl.mesh.dispatch_to_pwn_ai` | Boolean | `false` | `pwn-mesh` `/toggle-dispatch-to-pwn-ai` | When true, pwn-ai may answer TEXT_MESSAGE_APP on a securely encrypted channel that is listed in `ai_whitelist` and whose text begins with `@ai`. DMs are allowed when they reside on a whitelisted channel. |
| `runtime.repl.mesh.ai_whitelist` | Array | `[]` | `pwn-mesh` dispatch | Channel names pwn-ai is allowed to answer on. Empty means none. |
| `runtime.repl.mesh.serial.port` | String | `/dev/ttyACM0` | `pwn-mesh` → `Meshtastic::Serial.connect` `block_dev` | Serial device path. |
| `runtime.repl.mesh.serial.baud` | Integer | `115200` | `pwn-mesh` (serial) | Serial baud rate. |
| `runtime.repl.mesh.serial.bits` | Integer | `8` | `pwn-mesh` (serial) `data_bits` | Serial data bits. |
| `runtime.repl.mesh.serial.stop` | Integer | `1` | `pwn-mesh` (serial) `stop_bits` | Serial stop bits. |
| `runtime.repl.mesh.serial.parity` | Symbol | `:none` | `pwn-mesh` (serial) | Serial parity. |
| `runtime.repl.mesh.bluetooth.address` | String | - | `pwn-mesh` → `Meshtastic::Bluetooth.connect` | BLE MAC/address of the node. |
| `runtime.repl.mesh.tcp.host` | String | `127.0.0.1` | `pwn-mesh` → `Meshtastic::TCP.connect` | TCP host of the node. |
| `runtime.repl.mesh.tcp.port` | Integer | `4403` | `pwn-mesh` (tcp) | TCP port of the node. |
| `runtime.repl.mesh.mqtt.host` | String | `mqtt.meshtastic.org` | `pwn-mesh` → `Meshtastic::MQTT.connect` | MQTT broker hostname. |
| `runtime.repl.mesh.mqtt.port` | Integer | `1883` | `pwn-mesh` | MQTT broker port. |
| `runtime.repl.mesh.mqtt.tls` | Boolean | `false` | `pwn-mesh` | Use TLS to the MQTT broker. |
| `runtime.repl.mesh.mqtt.user` | String | `meshdev` | `pwn-mesh` | MQTT username. |
| `runtime.repl.mesh.mqtt.pass` | String | `large4cats` | `pwn-mesh` | MQTT password. |
| `runtime.repl.mesh.mqtt.client_id` | String | - | `pwn-mesh` | Optional MQTT client id. |
| `runtime.repl.mesh.mqtt.keep_alive` | Integer | `60` | `pwn-mesh` | Optional MQTT keep-alive seconds. |
| `runtime.repl.mesh.mqtt.ack_timeout` | Integer | `5` | `pwn-mesh` | Optional MQTT ack timeout seconds. |
| `runtime.repl.mesh.channel.active` | String | `LongFast` | `pwn-mesh` | Which named channel block below is used for TX/RX. |
| `runtime.repl.mesh.channel.<NAME>.psk` | String (b64) | `AQ==` | `pwn-mesh` | Channel pre-shared key. |
| `runtime.repl.mesh.channel.<NAME>.region` | String | - | `pwn-mesh` | Complete opaque MQTT prefix (e.g. `US/UT`), not the firmware regulatory region. |
| `runtime.repl.mesh.channel.<NAME>.topic` | String | - | `pwn-mesh` | MQTT topic filter to subscribe/publish (e.g. `2/e/#`). |
| `runtime.repl.mesh.channel.<NAME>.channel_num` | Integer | - | `pwn-mesh` | Legacy channel metadata, not a radio slot; use `radio_index` or resolved device channel metadata. |
| `runtime.repl.mesh.channel.<NAME>.from` | String | `!<mqtt client_id>` | `pwn-mesh` | Sender node id used on outbound packets. |
| `runtime.repl.mesh.channel.<NAME>.short_name` | String | - | `pwn-mesh` | Optional short name for that `from` node. A non-empty value is shown instead of the last four bytes of `from`. |
| `runtime.repl.mesh.theme.<role>` | String | `border`/`title`/`header`/`compose`/`selection`/`notice: cyan`, `status: green`, `category`/`value`/`footer: white`, `warning: red`, `local: green`, `peer: yellow` | `PWN::Runtime::REPL::Mesh.theme` / `.tone` | `pwn-mesh` TUI colors (schema 23); `local` and `peer` color RX lines by sender (schema 24). |
| `runtime.repl.aiconsole.theme.<role>` | String | see [pwn-ai Agent](pwn-ai-Agent.md) role table | `PWN::Runtime::REPL::AIConsole.theme` | `pwn-ai` curses console colors (formerly `ai.tui.theme`). |
| `recon.shodan.api_key` | String | - | `PWN::Recon::Shodan`, `Extrospection.osint_api_keys` | Shodan API key (passed as `api_key:` to `Shodan.*`; the `extro_osint` shodan feed reads it when `ai.agent.extrospection.osint.api_keys.shodan` is unset). |
| `bounty.hackerone.username` / `bounty.hackerone.api_key` | String | - | `PWN::Bounty::HackerOne` (Hacker API: `get_hacktivity`, `get_bounty_programs`, ...) | HackerOne username and API token (`token` is an accepted alias; ENV `HACKERONE_USERNAME` / `HACKERONE_API_KEY` / `HACKERONE_TOKEN` fall back). Redacted. |
| `scm.github.personal_access_token` | String | - | `PWN::SCM::Github` | GitHub PAT for REST calls (browser login is separate). Redacted. |
| `cloud.gcp.googleworkspace.oauth.{client_id,client_secret,refresh_token,bearer_token,expires_at,redirect_uri,scope,services}` | Strings | - | `PWN::Cloud::GCP::GoogleWorkspace` | Loopback OAuth client for Gmail / Calendar / Drive / Docs / Sheets. Redacted secrets. |
| `engagement.enforce` | String | `block` | `PWN::Engagement.in_scope?` | Any value except `off` refuses hosts outside the active engagement's scope. |
| `ai.capability.grantable` | Array | `[cap_net_raw]` | `PWN::AI::Capability.grantable_caps` | Linux capabilities the broker may grant to a sandboxed worker; schema 24 relocates the legacy `ai.capabilities` key here. |

### `ai.memory` / `ai.sessions` / `ai.cron`

| Key path | Type | Default | Consumed by | Purpose |
|---|---|---|---|---|
| `ai.memory.enabled` | Boolean | `true` | `PWN::AI::Memory` | Reserve - persistent memory on/off (currently always active; future gate). |
| `ai.memory.provider` | String | `file` | `PWN::AI::Memory` | Storage backend: `file` (`~/.pwn/memory.json`). `sqlite` reserved. |
| `ai.sessions.enabled` | Boolean | `true` | `PWN::AI::Sessions` | Reserve - transcript recording on/off (currently always active; future gate). |
| `ai.sessions.provider` | String | `jsonl` | `PWN::AI::Sessions` | Transcript format under `~/.pwn/sessions/`. |
| `ai.cron.enabled` | Boolean | `true` | `PWN::AI::Cron` | Reserve - scheduled-job subsystem on/off (currently always active; future gate). |
| `ai.cron.provider` | String | `yaml` | `PWN::AI::Cron` | Job store format (`~/.pwn/cron/jobs.yml`). |

### Top-level / miscellaneous

| Key path | Type | Default | Consumed by | Purpose |
|---|---|---|---|---|
| `targets` | Array\<String\> | - | `PWN::AI::Agent::Extrospection.web_anchors` | Engagement-scope URLs/hosts. Merged into `:web` snapshot anchors when `ai.agent.extrospection.web.allow_targets: true`. |

---

## Runtime-only keys on `PWN::Config::Env` (NOT stored in `pwn.yaml`)

These are injected by `PWN::Config::Mgmt.refresh_env` / `PWN::AI::Agent::Loop` after
the YAML is decrypted. They will appear on `PWN::Config::Env` in-process but are
**overwritten on every load**, so putting them in `pwn.yaml` has no effect.

| Key path | Set by | Purpose |
|---|---|---|
| `driver_opts.pwn_env_path` | `PWN::Config::Mgmt.refresh_env` / `PWN::Runtime::Driver::Parser` | Resolved path to the active `pwn.yaml` (from `--pwn_env` or default). |
| `driver_opts.pwn_dec_path` | `PWN::Config::Mgmt.refresh_env` / `PWN::Runtime::Driver::Parser` | Resolved path to the decryptor YAML (from `--pwn_dec` or default). |
| `pwn_skills_path` | `PWN::Config::Mgmt.refresh_env` | Absolute path to `~/.pwn/skills/`. |
| `pwn_memory_path` | `PWN::Config::Mgmt.refresh_env` | Absolute path to `~/.pwn/memory.json`. |
| `pwn_sessions_path` | `PWN::Config::Mgmt.refresh_env` | Absolute path to `~/.pwn/sessions/`. |
| `pwn_cron_path` | `PWN::Config::Mgmt.refresh_env` | Absolute path to `~/.pwn/cron/`. |
| `ai.providers.<engine>.response_history` | `PWN::Config::Mgmt.refresh_env` | Rolling chat history for the active engine (reset on every reload). |
| `ai.session_id` | `PWN::AI::Agent::Loop.run` | Active `PWN::AI::Sessions` id for the current turn (read by `sessions_current`, `mistakes_record`). |

---

## Redaction

`PWN::Config::Mgmt.redact_sensitive_artifacts` (and therefore `PWN::Config::Env::Redacted`)
masks sensitive fields including `access_token`, `admin_key`, `api_key`,
`auth_client_secret`, `bearer_token`, `client_secret`, `consumer_key`,
`id_token`, `key`, `pass`, `password`, `platform_access_token`, `psk`,
`refresh_token`, `secret_key` and `token`. Do not print `PWN::Config::Env`, grant
responses, device codes, consent URLs or raw request headers for diagnostics.

---

## Related files under `~/.pwn/`

`pwn.yaml` is edited through the vault UI. Personas and SOP skills have
separate operator-editable files; other files include machine-written state. See **[Persistence](Persistence.md)** for the full map
(`.schema`, `memory.json`, `memory.idx`, `learning.jsonl`,
`preferences.jsonl`, `mistakes.json`, `metrics.json`,
`reward_sentinel.json`, `extrospection.json`, `sessions/`,
`skills/<name>/SKILL.md`, `curriculum/`, `finetune/`, `cron/`,
`agents.yml`, `swarm/`, `backup/`, `quarantine/`).

`pwn setup --migrate` verifies (and `--fix` autorepairs) every
one of them against the running gem version.

Multi-agent personas are **not** configured here - they live in
`~/.pwn/agents.yml` and are managed with `agent_spawn` / `agent_list`
(see **[Swarm](Swarm.md)**).

[← Home](Home.md) · [Persistence](Persistence.md) · [pwn-ai Agent](pwn-ai-Agent.md) · [Extrospection](Extrospection.md)
