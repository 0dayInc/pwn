# frozen_string_literal: true

require 'fileutils'
require 'yaml'

module PWN
  module Config
    # Used to manage PWN configuration settings within PWN drivers.
    module Mgmt
      # Supported Method Parameters::
      # tmpl = PWN::Config::Mgmt.env_template
      #
      # The canonical current-release ~/.pwn/pwn.yaml shape as a pure Hash
      # (no I/O, no vault write, no puts).  Single source of truth used by:
      #   * PWN::Config::Mgmt.default_env      — seed a fresh ~/.pwn/pwn.yaml
      #   * PWN::Config::Migrate.vault_drift     — diff a user vault against this release
      #   * PWN::Config::Migrate.backfill_vault  — deep-merge missing keys UNDER the
      #     user values on `pwn setup --migrate --fix`
      public_class_method def self.env_template
        {
          ai: {
            active: 'grok',
            sandbox: 'off',
            router: {
              summarize: { engine: 'ollama', model: nil, fallbacks: [{ engine: 'openwebui' }], allow_frontier: false },
              plan: { engine: 'ollama', model: nil, fallbacks: [{ engine: 'openwebui' }], allow_frontier: false },
              exploit_dev: { engine: 'ollama', model: 'qwen2.5-coder', fallbacks: [{ engine: 'openai' }] },
              triage: { engine: 'ollama', model: nil, fallbacks: [{ engine: 'openwebui' }] }
            },
            module_reflection: false,
            providers: {
              grok: {
                base_uri: 'optional - Base URI for Grok - Use private base OR defaults to https://api.x.ai/v1',
                key: 'required - xAI Grok API Key',
                model: 'optional - Grok model to use',
                system_role_content: 'You are an ethically hacking xAI Grok agent.',
                temp: 'optional - Grok temperature',
                max_prompt_length: 256_000,
                reasoning_effort: 'optional - Grok reasoning effort (default medium; none disables)',
                # Optional device authorization; availability depends on xAI and the account.
                oauth: {
                  refresh_token: 'optional - xAI SuperGrok OAuth Refresh Token (durable; enables silent re-auth)',
                  bearer_token: 'optional - xAI SuperGrok OAuth Access Token (short-lived JWT; auto-refreshed if refresh_token set)',
                  client_id: 'optional - override public Grok-CLI client_id (default: b1a00492-073a-47ea-816f-4c329264a828)',
                  scope: 'optional - override OAuth scope (default: openid profile email offline_access grok-cli:access api:access)',
                  token_uri: 'optional - override OAuth token endpoint (default: https://auth.x.ai/oauth2/token)',
                  enroll: false
                }
              },
              openai: {
                base_uri: 'optional - Base URI for OpenAI - Use private base OR defaults to https://api.openai.com/v1',
                key: 'required - OpenAI API Key',
                model: 'optional - OpenAI model to use',
                system_role_content: 'You are an ethically hacking OpenAI agent.',
                temp: 'optional - OpenAI temperature',
                reasoning_effort: 'optional - OpenAI reasoning effort (default medium; API levels none..max — a catalog-only level such as ultra is sent as max)',
                max_tokens: 'optional - Max output tokens per response (default 16384). Mapped to OpenAI wire param max_completion_tokens.',
                max_prompt_length: 128_000,
                # OAuth support for ChatGPT / Codex subscriptions (in addition to API key)
                # Populate via pwn-vault (values stored encrypted in ~/.pwn/pwn.yaml)
                oauth: {
                  # OpenAI OAuth uses the PUBLIC Codex client (app_EMoamEEZ73f0CkXaXp7hrann) --
                  # NO client_secret. Run PWN::AI::Providers::OpenAI.obtain_oauth_bearer_token once
                  # (Codex device-code flow) then store refresh_token here; PWN refreshes
                  # the short-lived access_token automatically on every run.
                  refresh_token: 'optional - ChatGPT/Codex OAuth Refresh Token (durable; enables silent re-auth)',
                  bearer_token: 'optional - ChatGPT/Codex OAuth Access Token (short-lived JWT; auto-refreshed if refresh_token set)',
                  client_id: 'optional - override public Codex client_id (default: app_EMoamEEZ73f0CkXaXp7hrann)',
                  account_id: 'optional - ChatGPT account/workspace id (sent as ChatGPT-Account-Id when set)',
                  issuer: 'optional - override OAuth issuer (default: https://auth.openai.com)',
                  token_uri: 'optional - override OAuth token endpoint (default: https://auth.openai.com/oauth/token)',
                  enroll: false
                }
              },
              ollama: {
                # Direct Ollama server (stock: http://127.0.0.1:11434). No key required.
                base_uri: 'optional - Base URI for Ollama server (default http://127.0.0.1:11434)',
                key: 'optional - API key for direct Ollama cloud or a protected proxy; stock local servers need none',
                model: 'required - Ollama model tag to use',
                reasoning_effort: 'optional - think level published by /api/show',
                embed_model: 'optional - embedding model for PWN::AI::Memory::Index (default nomic-embed-text)',
                system_role_content: 'You are an ethically hacking Ollama agent.',
                temp: 'optional - Ollama temperature',
                tool_temp: 0.1, # lower temperature when tools are present (chat_with_tools)
                num_ctx: 32_768,
                # Cap decode length so thinking models cannot stream forever
                # (::Net::HTTP read_timeout only fires on idle gaps between chunks).
                num_predict: 4_096,
                think: true,
                keep_alive: '30m',
                # tighten each PromptBuilder block for the local model (nil = engine defaults)
                prompt_budget: { memory: 6, metrics: 3, mistakes: 3, learning: 2, extro: false },
                # omit format:'json' when tools present unless explicitly set (see chat_with_tools)
                # format: nil,
                result_max: 4_000, # tool-result cap for local models (frontier keeps Result::DEFAULT_MAX)
                max_prompt_length: 32_000
              },
              openwebui: {
                # Open WebUI gateway in front of one or more model backends.
                base_uri: 'required - Base URI for Open WebUI - e.g. https://openwebui.local',
                key: 'required - Open WebUI API key or JWT; the optional gateway exchange is for the model catalog only',
                oauth: { enroll: false, provider: nil, bearer_token: nil, expires_at: nil, gateway_uri: nil },
                model: 'required - model id/tag exposed by Open WebUI',
                reasoning_effort: 'optional - think level when the proxied model publishes named levels',
                embed_model: 'optional - embedding model for PWN::AI::Memory::Index when ollama direct is unset (default nomic-embed-text)',
                system_role_content: 'You are an ethically hacking Open WebUI agent.',
                temp: 'optional - Open WebUI temperature',
                tool_temp: 0.1, # lower temperature when tools are present (chat_with_tools)
                num_ctx: 32_768,
                num_predict: 4_096,
                think: true,
                keep_alive: '30m',
                prompt_budget: { memory: 6, metrics: 3, mistakes: 3, learning: 2, extro: false },
                result_max: 4_000,
                max_prompt_length: 32_000
              },
              anthropic: {
                base_uri: 'optional - Base URI for Anthropic - Use private base OR defaults to https://api.anthropic.com/v1',
                key: 'required - Anthropic API Key',
                model: 'optional - Anthropic model id to use (see provider docs for currently-supported ids)',
                reasoning_effort: 'optional - output_config.effort when the model supports it',
                system_role_content: 'You are an ethically hacking Anthropic agent.',
                temp: 'optional - Anthropic temperature',
                max_tokens: 'optional - Max output tokens per response (default 8192). Raise if tool calls truncate.',
                max_prompt_length: 200_000,
                # A Claude Platform access token is obtained and renewed outside PWN.
                oauth: { platform_access_token: nil }
              },
              gemini: {
                base_uri: 'optional - Base URI for Gemini - Use private base OR defaults to https://generativelanguage.googleapis.com/v1beta',
                key: 'required - Google Gemini API Key',
                oauth: { enroll: false, client_id: nil, client_secret: nil, quota_project: nil, bearer_token: nil, refresh_token: nil, expires_at: nil },
                model: 'optional - Gemini model id to use (see provider docs for currently-supported ids)',
                reasoning_effort: 'optional - thinkingLevel when the model supports named levels',
                system_role_content: 'You are an ethically hacking Gemini agent.',
                temp: 'optional - Gemini temperature',
                think: true,
                max_prompt_length: 1_000_000
              }
            },
            # teacher-student reflection: execute on :active, write durable lessons via this engine (nil = same as :active)
            reflect_engine: nil,
            # optional model override on :reflect_engine (nil = engine default)
            reflect_model: nil,
            agent: {
              native_tools: true,
              max_iters: 777,
              # Swarm (agent_ask/agent_debate) sub-agent recursion cap
              max_depth: 3,
              # run PWN::AI::Agent::Learning::Learning.auto_introspect after every final answer
              auto_introspect: true,
              # off, recommend, or auto-safe. A missing key means recommend.
              skill_review: 'recommend',
              # also run PWN::AI::Agent::Extrospection.auto_extrospect from auto_introspect
              # (host/repo/env probes only — no toolchain/GUI/net side-effects)
              auto_extrospect: true,
              # engine-agnostic scaffolding
              # plan-then-act pre-pass before the first tool: one full-context
              # hop whose reply feeds the TUI task outline and a p(success)
              # prediction, never the model (the request is its only goal).
              # nil/false = off on every engine; calibration and hot budgets
              # still force it.
              plan_first: nil,
              # Retrieval-augmented skills: before the first hop the request is
              # ranked against every SKILL.md under ~/.pwn/skills and the best
              # procedure skills plus PWN module cards are loaded into the
              # TASK SKILLS prompt block. nil counts/bytes = engine defaults
              # (3 / 2 / 20_000 bytes; 2 / 1 / 6_000 for ollama and openwebui).
              skill_rag: {
                enabled: true,
                top_k: nil,
                module_k: nil,
                budget_bytes: nil
              },
              # LLM request-kind classifier (statement|question|autonomous_goal).
              # nil = follow :task_summary_llm (default on). false = heuristic-only.
              request_kind_llm: nil,
              # LLM tangible-task decomposition for autonomous goals (default on).
              task_summary_llm: nil,
              tool_router: nil, # nil = auto (true when :active is local :ollama/:openwebui) — cuts ~11k→~3k schema tokens
              tool_preference: %w[memory_recall session_recall skills_recall pwn_eval shell mistakes_record mistakes_resolve learning_note_outcome memory_remember skills_update],
              escalation_persona: 'escalator', # Swarm persona for frontier corrective hints when a local model is stuck
              # sample E3 verify_as_reward: true|false|nil(auto: ~10% local / always frontier when CLAIM_RX hits)
              verify_as_reward: true,
              # end-of-turn auto_introspect policy for local: :always | :failure_only | :every_n (with introspect_every_n)
              local_introspect: :failure_only,
              introspect_every_n: 3,
              # Post-reply split: run Learning.auto_introspect on a daemon thread after
              # Loop.run has already decided the user-visible reply (default ON).
              defer_introspect: true,
              # Provider prompt-cache breakpoints. Anthropic uses cache_control
              # system blocks; OpenAI uses prompt_cache_key; Grok uses x-grok-conv-id;
              # Gemini splits systemInstruction parts for implicit prefix hits.
              prompt_cache: true,
              # S2/S3/S4 — nil = auto (ON for remote engines, OFF for ollama cost)
              critic: true,
              counterfactual: true,
              red_team_plan: true,
              hindsight: true,
              # nil = auto: ORM/PRM use LLM teacher on remote engines even when
              # module_reflection is false (keeps local heuristic-only)
              reward_llm: true,
              # optional cheaper model id for Reward.judge / .prm (nil = engine default)
              reward_model: nil,
              # judge/critic chat timeout seconds; nil = auto from the engine's
              # measured hop latency (PWN::AI::Agent::Metrics.engine_latency)
              reward_llm_timeout: nil,
              # emergency shrink only (provider blip, 401/403): tool pairs the
              # retried payload keeps; nil = auto from the engine's context
              # window (PWN::AI::Agent::Result.keep_pairs). Ordinary hops are
              # append-only: PWN::AI::Agent::Transcript compacts once per window fill.
              history_keep_tool_pairs: nil,
              # chars an older tool result keeps in history; nil = auto from the
              # engine's context window (PWN::AI::Agent::Result.history_tool_max_chars)
              history_tool_max_chars: nil,
              # R5 — live tabular Q / REINFORCE. nil/true = on; false = off.
              # Advisory only: never replaces TaskSummarizer / plan_first.
              policy: true,
              toolsets: nil,
              operator_account: nil,
              sessions_keep_days: 90,
              artifacts_keep_days: 90,
              max_total_mb: 512,
              model_routes: {
                summarize: nil,
                plan: nil,
                exploit_dev: nil,
                triage: nil,
                judge: nil,
                act: nil,
                sensitive: nil
              },
              taint: {
                mode: 'enforce'
              },
              learning: {
                max_baks: 5,
                compact_after_days: 30,
                reward: {
                  verifier_precedence: true
                }
              },
              profiles: {}
            },
            capability: {
              grantable: %w[cap_net_raw]
            },
            memory: {
              enabled: true,
              provider: 'file' # file | sqlite (future)
            },
            sessions: {
              enabled: true,
              provider: 'jsonl'
            },
            cron: {
              enabled: true,
              provider: 'yaml'
            }
            # multi-agent personas : ~/.pwn/agents.yml  (see PWN::AI::Agent::Swarm.help)
            # swarm bus            : ~/.pwn/swarm/<swarm_id>/bus.jsonl
          },
          engagement: {
            enforce: 'block'
          },
          runtime: {
            repl: {
              asm: {
                arch: PWN::Runtime::DetectOS.arch,
                endian: PWN::Runtime::DetectOS.endian.to_s,
                theme: {
                  prompt: 'white',
                  marker: 'green',
                  input: 'yellow',
                  splat: 'yellow'
                }
              },
              mesh: {
                admin_key: 'Public key authorized to send admin messages to nodes',
                transport: 'auto',
                dispatch_to_pwn_ai: false,
                ai_whitelist: [],
                serial: {
                  port: '/dev/ttyACM0',
                  baud: 115_200,
                  bits: 8,
                  stop: 1,
                  parity: :none
                },
                bluetooth: {
                  address: 'AA:BB:CC:DD:EE:FF'
                },
                tcp: {
                  host: '127.0.0.1',
                  port: 4403
                },
                mqtt: {
                  host: 'mqtt.meshtastic.org',
                  port: 1883,
                  tls: false,
                  user: 'meshdev',
                  pass: 'large4cats',
                  client_id: '',
                  keep_alive: 60,
                  ack_timeout: 5
                },
                channel: {
                  active: 'LongFast',
                  LongFast: {
                    psk: 'AQ==',
                    region: 'US/<STATE>',
                    topic: '2/e/#',
                    channel_num: 8,
                    from: '',
                    short_name: ''
                  },
                  PWN: {
                    psk: 'required - PSK for pwn channel',
                    region: 'US/<STATE>',
                    topic: '2/e/PWN/#',
                    channel_num: 99,
                    from: '',
                    short_name: ''
                  }
                },
                theme: {
                  border: 'cyan',
                  title: 'cyan',
                  header: 'cyan',
                  compose: 'cyan',
                  selection: 'cyan',
                  status: 'green',
                  category: 'white',
                  value: 'white',
                  notice: 'cyan',
                  footer: 'white',
                  warning: 'red',
                  local: 'green', # RX pane lines this node sent
                  peer: 'yellow' # RX pane lines from other nodes
                }
              },
              aiconsole: {
                theme: {
                  border: 'black',
                  title: 'red',
                  operator: 'red',
                  request: 'white',
                  assistant: 'white',
                  task: 'green',
                  tool: 'cyan',
                  result: 'yellow',
                  notice: 'cyan',
                  warning: 'red',
                  category: 'yellow',
                  value: 'white',
                  composer: 'white',
                  header: 'white',
                  footer: 'white',
                  prompt: 'red',
                  selection: 'red',
                  status: 'yellow'
                }
              }
            }
          },
          blockchain: {
            btc: {
              rpc_host: 'localhost',
              rpc_port: 8332,
              rpc_user: 'bitcoin RPC Username',
              rpc_pass: 'bitcoin RPC Password'
            }
          },
          recon: {
            hunter: { api_key: 'hunter.how API Key' },
            shodan: { api_key: 'SHODAN API Key' }
          },
          triage: {
            jiradatacenter: {
              base_uri: 'Jira Server Base API URI (e.g. https://jira.company.com/rest/api/latest)',
              token: 'Jira Server API Token'
            }
          },
          cloud: {
            gcp: {
              googleworkspace: {
                oauth: {
                  client_id: 'required - Google Cloud OAuth 2.0 client id (Desktop app)',
                  client_secret: 'required - Google Cloud OAuth 2.0 client secret',
                  refresh_token: 'optional - durable Google refresh token (enables silent re-auth)',
                  bearer_token: 'optional - Google access token (short-lived; auto-refreshed)',
                  expires_at: 'optional - unix epoch seconds when bearer_token expires',
                  redirect_uri: 'optional - loopback listener (default http://127.0.0.1:ephemeral/)',
                  scope: 'optional - override space-delimited Google scopes',
                  services: 'optional - email,calendar,drive,docs,sheets or all'
                }
              }
            }
          }
        }
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # env = PWN::Config::Mgmt.default_env(
      #   pwn_env_path: 'optional - Path to pwn.yaml file. Defaults to ~/.pwn/pwn.yaml',
      #   pwn_dec_path: 'optional - Legacy decryptor path; defaults to the vault path plus .decryptor',
      #   yubikey: 'optional - Explicit hardware opt-in with slot, serial, reader, device_path, connection, timeout selector'
      # )
      public_class_method def self.default_env(opts = {})
        pwn_env_path = opts[:pwn_env_path] || File.join(Dir.home, '.pwn', 'pwn.yaml')
        pwn_dec_path = opts[:pwn_dec_path] || "#{pwn_env_path}.decryptor"
        yubikey = opts[:yubikey]
        raise ArgumentError, 'yubikey must be a selector Hash' unless yubikey.nil? || yubikey.is_a?(Hash)

        if yubikey
          puts "[*] Writing YubiKey-protected PWN::Config::Env to #{pwn_env_path}; no software decryptor is created."
        else
          puts "
          [*] NOTICE:
          1. Writing minimal PWN::Config::Env to:
             #{pwn_env_path}
          2. Your decryptor file will be written to:
             #{pwn_dec_path}
          3. Use the pwn-vault command in the pwn prototyping driver to update:
             #{pwn_env_path}
          4. For optimal security, it's recommended to move:
             #{pwn_dec_path}
             to a secure location and use the --pwn-dec parameter for PWN drivers.
          "
        end
        env = env_template

        # YAML tags preserve symbol keys without rewriting multiline scalar bytes.
        yaml_env = YAML.dump(env)
        FileUtils.mkdir_p(File.dirname(pwn_env_path), mode: 0o700)
        if yubikey
          encrypted = PWN::Vault.encrypt_data(data: yaml_env, yubikey: yubikey)
          File.open(pwn_env_path, File::WRONLY | File::CREAT | File::EXCL, 0o600) { |file| file.write(encrypted) }
        else
          File.write(pwn_env_path, yaml_env)
          # Change file permission to 600
          File.chmod(0o600, pwn_env_path)
          PWN::Vault.create(file: pwn_env_path, decryptor_file: pwn_dec_path)
        end

        # Ensure skills dir for pwn-ai agent (in parent of pwn_env_path)
        pwn_env_root = File.dirname(pwn_env_path)
        pwn_skills_path = File.join(pwn_env_root, 'skills')
        FileUtils.mkdir_p(pwn_skills_path)

        env[:driver_opts] = {
          pwn_env_path: pwn_env_path,
          pwn_dec_path: pwn_dec_path
        }

        Pry.config.refresh_pwn_env = false if defined?(Pry)
        env[:pwn_skills_path] = pwn_skills_path
        PWN::Config::Mgmt.install_default_skills(pwn_skills_path: pwn_skills_path)
        PWN::Config::Mgmt.load_skills(pwn_skills_path: pwn_skills_path)

        # pwn-ai agent: memory/sessions/cron paths
        env[:pwn_memory_path] = PWN::AI::Memory::MEMORY_FILE if defined?(PWN::AI::Memory)
        env[:pwn_sessions_path] = PWN::AI::Sessions.sessions_dir if defined?(PWN::AI::Sessions)
        env[:pwn_cron_path] = PWN::AI::Cron.cron_dir if defined?(PWN::AI::Cron)
        PWN::AI::Cron.install_defaults if defined?(PWN::AI::Cron) && PWN::AI::Cron.respond_to?(:install_defaults)

        PWN::Config::Env.install(store: env.freeze)
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # PWN::Config::Mgmt.redact_sensitive_artifacts(
      #   config: 'optional - Hash to redact sensitive artifacts from.  Defaults to PWN::Config::Env'
      # )
      public_class_method def self.redact_sensitive_artifacts(opts = {})
        redact_config(config: opts[:config] || PWN::Config::Env.to_h, depth: 0)
      end

      private_class_method def self.redact_config(opts = {})
        config = opts[:config]
        depth = opts[:depth]
        raise JSON::NestingError, 'redaction exceeds configuration nesting limit (100)' if depth >= 100
        return config.map { |value| value.is_a?(Hash) || value.is_a?(Array) ? redact_config(config: value, depth: depth + 1) : value } if config.is_a?(Array)

        sensitive_keys = %i[
          access_token
          admin_key
          api_key
          auth_client_secret
          bearer_token
          client_secret
          consumer_key
          id_token
          key
          pass
          password
          platform_access_token
          psk
          refresh_token
          secret_key
          token
          pin
          new_pin
          admin_pin
          puk
          new_puk
          management_key
          new_management_key
          management_password
          access_code
          new_access_code
          oath_secret
          oath_password
          unlock_code
          unlock_password
          lock_code
          new_lock_code
          reset_code
          scp
          scp_key
          scp_keys
          scp03_key
          scp11_key
          static_password
          hmac_secret
        ]

        # Transform values at the current level: redact sensitive keys
        config.transform_values.with_index do |v, k|
          if sensitive_keys.include?(config.keys[k].to_s.downcase.tr('-', '_').to_sym)
            '>>> REDACTED >>> USE `pwn-vault` FOR ADMINISTRATION <<< REDACTED <<<'
          else
            v.is_a?(Hash) || v.is_a?(Array) ? redact_config(config: v, depth: depth + 1) : v
          end
        end
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # env = PWN::Config::Mgmt.init_driver_options
      public_class_method def self.init_driver_options
        env = {
          driver_opts: {
            pwn_env_path: nil,
            pwn_dec_path: nil
          }
        }
        PWN::Config::Env.install(store: env)
        # puts '[*] Loaded driver options.'
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # PWN::Config::Mgmt.refresh_env(
      #   pwn_env_path: 'optional - Path to pwn.yaml file.  Defaults to ~/.pwn/pwn.yaml',
      #   pwn_dec_path: 'optional - Legacy decryptor path; not needed for hardware vaults',
      #   non_interactive: 'optional - Pass true to skip the prompt for a missing provider API key',
      #   yubikey: 'optional - Hardware selector override or explicit opt-in for a new vault'
      # )

      # Deep-fill missing Hash keys from defaults into target (mutates target).
      # Existing keys (including explicit false/nil) are preserved — only
      # ABSENT keys are filled. Arrays and scalars on either side are left alone.
      private_class_method def self.deep_fill!(opts = {})
        target = opts[:target]
        defaults = opts[:defaults]
        return target unless target.is_a?(Hash) && defaults.is_a?(Hash)

        defaults.each do |k, v|
          if !target.key?(k)
            target[k] = v.is_a?(Hash) ? deep_fill!(target: {}, defaults: v) : v
          elsif target[k].is_a?(Hash) && v.is_a?(Hash)
            deep_fill!(target: target[k], defaults: v)
          end
        end
        target
      end

      # Inject AI engine + agent scaffolding defaults into a vault-loaded env
      # hash before freeze. Never overwrites operator choices already in the vault.
      # Also seeds a missing engine block when ai.active points at a known engine
      # that is absent from older vaults (e.g. active: ollama with no ai.ollama
      # hash) so refresh_env does not NoMethodError on env[:ai][engine][:key].
      private_class_method def self.merge_ai_defaults!(opts = {})
        env = opts[:env]
        return env unless env.is_a?(Hash) && env[:ai].is_a?(Hash)

        env[:ai][:agent] = {} unless env[:ai][:agent].is_a?(Hash)
        env[:ai][:agent][:profiles] = {} unless env[:ai][:agent][:profiles].is_a?(Hash)
        ai_tmpl = env_template[:ai]
        return env unless ai_tmpl.is_a?(Hash)

        # Deep-fill every Hash-shaped ai.* slot from the release template
        # (engines + :agent). Scalars like :active / :module_reflection are
        # left untouched — only ABSENT nested keys are supplied.
        ai_tmpl.each do |slot, defaults|
          next unless defaults.is_a?(Hash)

          env[:ai][slot] = {} unless env[:ai][slot].is_a?(Hash)
          deep_fill!(target: env[:ai][slot], defaults: defaults)
        end

        # If active names a supported engine and its provider slot is still
        # non-Hash, force an empty Hash so callers can index safely.
        engine = env[:ai][:active].to_s.downcase.to_sym
        env[:ai][:providers] = {} unless env[:ai][:providers].is_a?(Hash)
        providers = env[:ai][:providers]
        providers[engine] = {} if !engine.empty? && engine != :agent && !providers[engine].is_a?(Hash)
        hoist_provider_keys!(env: env)

        env
      rescue StandardError => e
        warn "[pwn/config] merge_ai_defaults! swallowed: #{e.class}: #{e.message}"
        env
      end

      public_class_method def self.relocate_env!(opts = {})
        document = opts[:document] || opts[:env]
        template = opts[:template] || env_template
        align_namespaces!(document: document)
        fold_misplaced!(user: document, tmpl: template)
        relocate_nested!(user: document, tmpl: template)
        document
      end

      # A nested ai key the template does not define is what a backfill left behind when
      # it applied the root moves below the root. Put those settings back; stored values win.
      private_class_method def self.fold_misplaced!(opts = {})
        user = opts[:user]
        tmpl = opts[:tmpl]
        return user unless user.is_a?(Hash) && tmpl.is_a?(Hash)

        tmpl.each do |key, nested|
          child = user[key]
          next unless child.is_a?(Hash) && nested.is_a?(Hash)

          stray = child[:ai]
          if stray.is_a?(Hash) && !nested.key?(:ai)
            %i[memory sessions cron].each do |name|
              next unless stray.key?(name)

              current = child[name]
              child[name] = stray.delete(name)
              deep_fill!(target: child[name], defaults: current) if current.is_a?(Hash) && child[name].is_a?(Hash)
            end
            child.delete(:ai) if stray.empty?
          end
          fold_misplaced!(user: child, tmpl: nested)
        end
        user
      end

      # Move stored keys onto the current module path and drop keys with no module.
      private_class_method def self.align_namespaces!(opts = {})
        document = opts[:document]
        return document unless document.is_a?(Hash)

        [
          [%i[plugins asm], %i[runtime repl asm]],
          [%i[plugins blockchain bitcoin], %i[blockchain btc]],
          [%i[plugins github], %i[scm github]],
          [%i[plugins hackerone], %i[bounty hackerone]],
          [%i[plugins hunter], %i[recon hunter]],
          [%i[plugins shodan], %i[recon shodan]],
          [%i[plugins jira_data_center], %i[triage jiradatacenter]],
          [%i[plugins google_workspace], %i[cloud gcp googleworkspace]],
          [%i[plugins meshtastic], %i[runtime repl mesh]],
          [%i[ai learning], %i[ai agent learning]],
          [%i[ai reward], %i[ai agent learning reward]],
          [%i[ai capabilities], %i[ai capability]],
          [%i[ai engagement], %i[engagement]],
          [%i[ai taint], %i[ai agent taint]],
          [%i[ai tui], %i[runtime repl aiconsole]],
          [%i[ai google], %i[recon google]],
          [%i[memory], %i[ai memory]],
          [%i[sessions], %i[ai sessions]],
          [%i[cron], %i[ai cron]],
          [%i[ai_sandbox], %i[ai sandbox]],
          [%i[ai_router], %i[ai router]],
          [%i[ai_profiles], %i[ai agent profiles]]
        ].each { |from, to| move_vault_path!(document: document, from: from, to: to) }

        document[:ai].delete(:openclaw) if document[:ai].is_a?(Hash)
        retire_tuning_defaults!(document: document)
        document.delete(:plugins) if document[:plugins].is_a?(Hash) && document[:plugins].empty?
        document.delete(:plugins) if document[:plugins].is_a?(Hash) && document[:plugins].keys.all? { |key| %i[asm blockchain github hackerone hunter shodan jira_data_center google_workspace meshtastic].include?(key) }
        document
      end

      # Tuning numbers the harness now derives at run time (the inline
      # history budget from the engine's context window, the judge timeout
      # from measured hop latency). A stored value equal to the number the
      # template used to ship is the template's, not the operator's, and
      # becomes nil (= auto); any other value stays as the operator set it.
      RETIRED_TUNING_DEFAULTS = {
        %i[ai agent history_tool_max_chars] => 2_000,
        %i[ai agent reward_llm_timeout] => 12,
        %i[ai agent history_keep_tool_pairs] => 6
      }.freeze

      private_class_method def self.retire_tuning_defaults!(opts = {})
        document = opts[:document]
        RETIRED_TUNING_DEFAULTS.each do |path, shipped|
          parent = vault_dig(document: document, path: path[0..-2])
          next unless parent.is_a?(Hash) && parent.key?(path.last) && parent[path.last] == shipped

          parent[path.last] = nil
        end
        document
      end

      private_class_method def self.move_vault_path!(opts = {})
        document = opts[:document]
        from = opts[:from]
        to = opts[:to]
        legacy = vault_dig(document: document, path: from)
        return document if legacy.nil?

        parent = vault_mkdir(document: document, path: to[0..-2])
        leaf = to.last
        current = parent[leaf]
        parent[leaf] = legacy
        deep_fill!(target: parent[leaf], defaults: current) if current.is_a?(Hash) && parent[leaf].is_a?(Hash)
        vault_delete(document: document, path: from)
        document
      end

      private_class_method def self.vault_dig(opts = {})
        cursor = opts[:document]
        opts[:path].each do |key|
          return nil unless cursor.is_a?(Hash)

          cursor = cursor[key]
        end
        cursor
      end

      private_class_method def self.vault_mkdir(opts = {})
        cursor = opts[:document]
        opts[:path].each do |key|
          cursor[key] = {} unless cursor[key].is_a?(Hash)
          cursor = cursor[key]
        end
        cursor
      end

      private_class_method def self.vault_delete(opts = {})
        path = opts[:path]
        parent = vault_dig(document: opts[:document], path: path[0..-2])
        parent.delete(path.last) if parent.is_a?(Hash)
      end

      private_class_method def self.relocate_nested!(opts = {})
        user = opts[:user]
        tmpl = opts[:tmpl]
        return user unless user.is_a?(Hash) && tmpl.is_a?(Hash)

        tmpl.each do |key, nested|
          next unless nested.is_a?(Hash)

          nested.each do |child, child_tmpl|
            next unless child_tmpl.is_a?(Hash)
            next if tmpl.key?(child)

            legacy = user[child]
            next unless legacy.is_a?(Hash)

            dest = user[key].is_a?(Hash) ? user[key] : (user[key] = {})
            current = dest[child]
            dest[child] = legacy
            deep_fill!(target: dest[child], defaults: current) if current.is_a?(Hash)
            deep_fill!(target: dest[child], defaults: child_tmpl)
            user.delete(child)
          end
          relocate_nested!(user: user[key], tmpl: nested) if user[key].is_a?(Hash)
        end
        user
      end

      private_class_method def self.hoist_provider_keys!(opts = {})
        relocate_env!(document: opts[:env])
      end

      public_class_method def self.refresh_env(opts = {})
        pwn_env_root = "#{Dir.home}/.pwn"
        pwn_env_path = opts[:pwn_env_path] ||= "#{pwn_env_root}/pwn.yaml"
        pwn_env_root = File.dirname(pwn_env_path)
        FileUtils.mkdir_p(pwn_env_root)

        pwn_skills_path = File.join(pwn_env_root, 'skills')
        FileUtils.mkdir_p(pwn_skills_path)

        return default_env(pwn_env_path: pwn_env_path, pwn_dec_path: opts[:pwn_dec_path], yubikey: opts[:yubikey]) unless File.exist?(pwn_env_path)

        is_encrypted = PWN::Vault.file_encrypted?(file: pwn_env_path)
        raise "PWN Environment (#{pwn_env_path}) is not encrypted!  Use PWN::Vault.create(file: '#{pwn_env_path}', decryptor_file: '#{pwn_env_path}.decryptor') to encrypt it." unless is_encrypted

        pwn_dec_path = opts[:pwn_dec_path] ||= "#{pwn_env_path}.decryptor"
        access = PWN::Vault.access_options(
          file: pwn_env_path,
          decryptor_file: pwn_dec_path,
          key: opts[:key],
          iv: opts[:iv],
          yubikey: opts[:yubikey]
        )
        env = PWN::Vault.dump(access.merge(file: pwn_env_path))

        valid_ai_engines = PWN::AI::Router::ENGINE_MOD.keys.map(&:to_sym)

        raise "ERROR: PWN Environment (#{pwn_env_path}) is missing ai: Hash" unless env.is_a?(Hash) && env[:ai].is_a?(Hash)

        engine = env[:ai][:active].to_s.downcase.to_sym
        raise "ERROR: Unsupported AI Engine: #{engine} in #{pwn_env_path}.  Supported AI Engines:\n#{valid_ai_engines.inspect}" unless valid_ai_engines.include?(engine)

        # Backfill missing ai.<engine> / ai.agent keys from env_template BEFORE
        # indexing env[:ai][engine][:key]. Older vaults may set ai.active to a
        # newly supported engine (e.g. ollama) without shipping that engine's
        # config block yet.
        merge_ai_defaults!(env: env)

        # Normalize boolean shorthand in memory, not in the operator's vault.
        valid_ai_engines.each do |name|
          config = env[:ai][:providers].fetch(name)
          config[:oauth] = PWN::AI::ProviderAuth.options(config) if [true, false].include?(config[:oauth])
        end
        provider = env[:ai][:providers][engine]
        missing_auth = PWN::AI::ProviderAuth.status(engine: engine, config: provider) == :missing
        non_interactive = opts[:non_interactive] || PWN::AI::ProviderAuth.options(provider)[:non_interactive]
        provider[:key] = PWN::Auth::Prompt.mask_password(prompt: "#{engine} API key (see AI-Integration.md for sign-in alternatives)") if missing_auth && PWN::AI::ProviderAuth.interactive?(non_interactive: non_interactive)

        model = env[:ai][:providers][engine][:model]
        system_role_content = env[:ai][:providers][engine][:system_role_content]

        # Reset the ai response history on env refresh
        env[:ai][:providers][engine][:response_history] = {
          id: '',
          object: '',
          model: model,
          usage: {},
          choices: [
            {
              role: 'system',
              content: system_role_content
            }
          ]
        }

        # These two lines should be immutable for the session
        env[:driver_opts] = {
          pwn_env_path: pwn_env_path,
          pwn_dec_path: pwn_dec_path
        }

        # Make pwn-ai aware of the skills folder in pwn_env parent (before freeze)
        env[:pwn_skills_path] = pwn_skills_path if defined?(pwn_skills_path)
        if defined?(pwn_skills_path)
          PWN::Config::Mgmt.install_default_skills(pwn_skills_path: pwn_skills_path)
          PWN::Config::Mgmt.load_skills(pwn_skills_path: pwn_skills_path)
        end

        # pwn-ai agent: memory, sessions, cron paths (before freeze)
        env[:pwn_memory_path] = PWN::AI::Memory::MEMORY_FILE if defined?(PWN::AI::Memory)
        PWN::AI::Memory.load if defined?(PWN::AI::Memory)
        env[:pwn_sessions_path] = PWN::AI::Sessions.sessions_dir if defined?(PWN::AI::Sessions)
        env[:pwn_cron_path] = PWN::AI::Cron.cron_dir if defined?(PWN::AI::Cron)
        PWN::AI::Cron.install_defaults if defined?(PWN::AI::Cron) && PWN::AI::Cron.respond_to?(:install_defaults)

        # Fill missing ai.agent / ai.ollama knobs from code defaults so older
        # vault files pick up Ollama/RL fixes (tool_router nil-auto, tool_preference
        # memory_recall-first, local introspect policy, history compaction, result_max,
        # escalation default) without requiring a full pwn-vault rewrite. Explicit
        # vault values always win — deep_merge only supplies ABSENT keys.
        merge_ai_defaults!(env: env)

        # Assign the refreshed env to PWN::Config::Env

        PWN::Config::Env.install(store: env.freeze)

        # Redact sensitive artifacts from PWN::Config::Env and store in PWN::Config::Env::Redacted

        env_redacted = redact_sensitive_artifacts(config: env)
        PWN::Config::Env.install_redacted(redacted: env_redacted.freeze)

        Pry.config.refresh_pwn_env = false if defined?(Pry)

        puts "[*] PWN::Config::Env loaded via: #{pwn_env_path}\n"

        # Upgrade drift — cheap schema-stamp check only (no per-file probes).
        if defined?(PWN::Config::Migrate) && PWN::Config::Migrate.needed?
          puts "[!] ~/.pwn state predates pwn #{PWN::VERSION} (schema " \
               "#{PWN::Config::Migrate.installed_schema} < #{PWN::Config::Migrate::SCHEMA_VERSION}). " \
               'Run `pwn setup --migrate --fix` to autofix (backup taken first).'
        end
      rescue StandardError => e
        raise e
      end

      # ──────────────────────────────────────────────────────────────────────
      #  SKILLS  (agentskills.io/specification conformant, with legacy shim)
      # ──────────────────────────────────────────────────────────────────────
      #
      # On-disk layout (spec):
      #   ~/.pwn/skills/<name>/SKILL.md      ← required entrypoint, YAML frontmatter
      #   ~/.pwn/skills/<name>/scripts/      ← optional files; ignored by the catalog
      #   ~/.pwn/skills/<name>/references/   ← optional supporting docs
      #   ~/.pwn/skills/<name>/assets/       ← optional binary assets
      #
      # Legacy flat files are cataloged as data, including Ruby source:
      #   ~/.pwn/skills/<name>.{md,txt,rb,skill,yml,yaml}
      #
      # Frontmatter (SKILL.md, `---` YAML block at top of file):
      #   name:         REQUIRED  [a-z0-9-]{1,64}, must equal parent dir name
      #   description:  REQUIRED  1..1024 chars
      #   license:      optional
      #   metadata:     optional  Hash (pwn stores references here too)
      #   allowed-tools: optional Array of toolset names
      # ──────────────────────────────────────────────────────────────────────

      SKILL_ENTRY = 'SKILL.md'
      SKILL_NAME_RE = /\A[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?\z/

      # Keep the directory with the entries, including when none were found.
      class SkillCatalog < Hash
        attr_reader :root

        def initialize(root)
          super()
          @root = root.freeze
        end
      end

      # Returns nil for an absent catalog or a plain Hash supplied by an embedder.
      public_class_method def self.active_skill_root
        catalog = PWN::AI::Skills if defined?(PWN::AI::Skills)
        catalog.root if catalog.is_a?(SkillCatalog)
      end

      # Supported Method Parameters::
      # pwn_skills_path = PWN::Config::Mgmt.pwn_skills_path(
      #   pwn_env_path: 'optional - Path to pwn.yaml file.  Defaults to ~/.pwn/pwn.yaml'
      # )
      public_class_method def self.pwn_skills_path(opts = {})
        pwn_env_path = opts[:pwn_env_path] ||= "#{Dir.home}/.pwn/pwn.yaml"
        File.join(File.dirname(pwn_env_path), 'skills')
      end

      # Supported Method Parameters::
      # name = PWN::Config::Mgmt.sanitize_skill_name(name: 'My Cool Skill!')
      #
      # Coerce to an agentskills.io-valid identifier:
      #   downcase → non [a-z0-9] → '-' → squeeze '-' → strip edge '-' → cap 64.
      # Raises ArgumentError when the result is empty.
      public_class_method def self.sanitize_skill_name(opts = {})
        n = opts[:name].to_s.downcase
                       .gsub(/[^a-z0-9-]+/, '-')
                       .gsub(/-{2,}/, '-')
                       .gsub(/\A-+|-+\z/, '')[0, 64]
                       .to_s
                       .gsub(/-+\z/, '') # re-strip in case truncation left a trailing '-'
        raise ArgumentError, "skill name #{opts[:name].inspect} sanitises to empty" if n.empty?
        raise ArgumentError, "skill name #{n.inspect} !~ #{SKILL_NAME_RE.inspect}" unless n.match?(SKILL_NAME_RE)

        n
      end

      # Supported Method Parameters::
      # fm = PWN::Config::Mgmt.parse_skill_frontmatter(content: '...')
      #
      # → { frontmatter: Hash(String keys), body: String }
      # Missing / malformed frontmatter returns { frontmatter: {}, body: content }.
      public_class_method def self.parse_skill_frontmatter(opts = {})
        content = opts[:content].to_s
        opening = content.match(/\A---[ \t]*\r?\n/)
        return { frontmatter: {}, body: content } unless opening

        closing = content.match(/^---[ \t]*(?:\r?\n|\z)/, opening.end(0))
        return { frontmatter: {}, body: content } unless closing

        require 'yaml'
        raw = content[opening.end(0)...closing.begin(0)]
        fm  = YAML.safe_load(raw, permitted_classes: [Symbol, Date, Time], aliases: true) || {}
        fm  = {} unless fm.is_a?(Hash)
        body = content[closing.end(0)..].to_s
        { frontmatter: fm, body: body }
      rescue StandardError
        { frontmatter: {}, body: content }
      end

      # Supported Method Parameters::
      # refs = PWN::Config::Mgmt.parse_skill_references(content: '...')
      #
      # Extracts an Array of reference strings (URLs, CWE/CVE/ATT&CK ids, etc.)
      # from a skill body. Supports three sources, merged & uniq'd:
      #   1) frontmatter `references:` (legacy pwn)
      #   2) frontmatter `metadata: { references: [...] }` (spec-conformant slot)
      #   3) markdown `## References` bullet section
      public_class_method def self.parse_skill_references(opts = {})
        content = opts[:content].to_s
        parsed  = parse_skill_frontmatter(content: content)
        fm      = parsed[:frontmatter]
        refs    = []

        refs.concat(Array(fm['references'] || fm[:references]).map(&:to_s))
        md = fm['metadata'] || fm[:metadata]
        refs.concat(Array(md['references'] || md[:references]).map(&:to_s)) if md.is_a?(Hash)

        if content =~ /^\s*\#{1,3}\s*References\s*$/i
          in_section = false
          content.each_line do |line|
            if line =~ /^\s*\#{1,3}\s*References\s*$/i
              in_section = true
              next
            end
            next unless in_section
            break if line =~ /^\s*\#{1,3}\s+\S/

            l = line.strip.sub(/^[-*]\s*/, '')
            refs << l unless l.empty?
          end
        end

        refs.map(&:strip).reject(&:empty?).uniq
      rescue StandardError
        []
      end

      # Supported Method Parameters::
      # out = PWN::Config::Mgmt.write_skill(
      #   name:        'required - free-form; sanitised to [a-z0-9-]',
      #   content:     'required - markdown body (WITHOUT frontmatter)',
      #   description: 'optional - 1..1024 chars; derived from body when omitted',
      #   references:  'optional - Array of URLs / CWE / CVE / ATT&CK / NIST ids',
      #   license:     'optional - SPDX id or free text',
      #   metadata:    'optional - Hash of arbitrary metadata',
      #   allowed_tools:   'optional - Array of toolset names',
      #   pwn_skills_path: 'optional - override skills root'
      # )
      #
      # The single agentskills.io-conformant writer used by skill_create,
      # learning_distill_skill and migrate_legacy_skills. Always writes
      # <root>/<name>/SKILL.md with required name+description frontmatter.
      public_class_method def self.write_skill(opts = {})
        root = opts[:pwn_skills_path] || pwn_skills_path
        name = sanitize_skill_name(name: opts[:name])
        body = opts[:content].to_s
        raise ArgumentError, 'content is required' if body.strip.empty?

        # If caller handed us a body that already has frontmatter, strip &
        # merge it so we never emit doubled `---` blocks.
        parsed = parse_skill_frontmatter(content: body)
        body   = parsed[:body].to_s.sub(/\A\n+/, '')
        merged = parsed[:frontmatter]

        desc = (opts[:description] || merged['description'] || merged[:description]).to_s.strip
        if desc.empty?
          first = body.lines.reject { |l| l.strip.empty? || l.strip.start_with?('#') }.first.to_s.strip
          first = body.lines.first.to_s.strip.sub(/^#+\s*/, '') if first.empty?
          desc  = first[0, 1024]
        end
        desc = desc[0, 1024]
        raise ArgumentError, 'description could not be derived (empty body?)' if desc.empty?

        refs  = (Array(opts[:references]) + Array(merged['references']) + Array(merged[:references]))
                .map(&:to_s).map(&:strip).reject(&:empty?).uniq
        meta  = merged['metadata'] || merged[:metadata] || {}
        meta  = {} unless meta.is_a?(Hash)
        meta  = meta.merge(opts[:metadata]) if opts[:metadata].is_a?(Hash)
        meta['references'] = refs unless refs.empty?

        fm = { 'name' => name, 'description' => desc }
        fm['license']       = opts[:license].to_s                       if opts[:license]
        fm['allowed-tools'] = Array(opts[:allowed_tools]).map(&:to_s)   if opts[:allowed_tools]
        fm['metadata']      = meta                                      unless meta.empty?

        require 'yaml'
        frontmatter = YAML.dump(fm).sub(/\A---\n/, '') # YAML.dump already emits leading ---
        out = "---\n#{frontmatter}---\n\n#{body.rstrip}\n"
        out << "\n## References\n#{refs.map { |r| "- #{r}" }.join("\n")}\n" if refs.any? && body !~ /^\#{1,3}\s*References\s*$/i

        dir  = File.join(root, name)
        path = File.join(dir, SKILL_ENTRY)
        FileUtils.mkdir_p(dir)
        File.write(path, out)

        { name: name, dir: dir, path: path, bytes: out.bytesize, description: desc, references: refs, format: :agentskills }
      end

      # Supported Method Parameters::
      # report = PWN::Config::Mgmt.migrate_legacy_skills(
      #   pwn_skills_path: 'optional - override skills root',
      #   delete_legacy:   'optional - remove flat file after migration (default true)'
      # )
      #
      # One-shot converter: every flat ~/.pwn/skills/*.md (etc.) becomes a
      # spec-conformant <name>/SKILL.md with backfilled frontmatter. Idempotent.
      public_class_method def self.migrate_legacy_skills(opts = {})
        root = opts[:pwn_skills_path] || pwn_skills_path
        del  = opts.fetch(:delete_legacy, true)
        migrated = []
        Dir.glob(File.join(root, '*.{rb,md,txt,skill,yml,yaml}')).each do |legacy|
          content = File.read(legacy)
          base    = File.basename(legacy, '.*')
          out     = write_skill(name: base, content: content, pwn_skills_path: root)
          if File.extname(legacy) == '.rb'
            FileUtils.mkdir_p(File.join(out[:dir], 'scripts'))
            FileUtils.cp(legacy, File.join(out[:dir], 'scripts', File.basename(legacy)))
          end
          FileUtils.rm_f(legacy) if del
          migrated << { from: legacy, to: out[:path] }
        rescue StandardError => e
          migrated << { from: legacy, error: e.message }
        end
        load_skills(pwn_skills_path: root)
        { migrated: migrated.length, details: migrated }
      end

      DEFAULT_SKILLS_DIR = File.expand_path('../../../etc/default_skills', __dir__)

      public_class_method def self.default_skill_names(opts = {})
        root = opts[:source] || opts[:root] || default_skills_dir
        names = []
        each_skill_md(root: root) { |_path, rel_dir| names << rel_dir }
        names.sort
      end

      public_class_method def self.default_skills_dir(opts = {})
        return DEFAULT_SKILLS_DIR if opts.is_a?(Hash)

        DEFAULT_SKILLS_DIR
      end

      # Seed bundled skills into ~/.pwn/skills (or pwn_skills_path:).
      # Every SKILL.md under etc/default_skills is copied, preserving
      # relative path. SOP SKILL.md files are left alone so operator
      # edits survive upgrades. Generated module skills under pwn/ are
      # overwritten by ModuleSkills.install. scripts/ are never copied
      # from the gem templates.
      public_class_method def self.install_default_skills(opts = {})
        root = opts[:pwn_skills_path] || pwn_skills_path
        src_root = opts[:source] || default_skills_dir
        return [] if root.to_s.empty? || !Dir.exist?(src_root.to_s)

        FileUtils.mkdir_p(root)
        seeded = []
        each_skill_md(root: src_root) do |src, rel_dir|
          next if module_skill_rel?(rel: rel_dir)

          dest_dir = File.join(root, rel_dir)
          dest = File.join(dest_dir, SKILL_ENTRY)
          unless File.file?(dest)
            FileUtils.mkdir_p(dest_dir)
            FileUtils.cp(src, dest)
            seeded << { name: rel_dir, path: dest }
          end
          copy_missing_references(source_dir: File.dirname(src), dest_dir: dest_dir)
        end
        if defined?(PWN::AI::ModuleSkills) && PWN::AI::ModuleSkills.respond_to?(:install)
          PWN::AI::ModuleSkills.install(
            pwn_skills_path: root,
            source: File.join(src_root, 'pwn')
          )
        end
        seeded
      rescue StandardError => e
        warn "[PWN::Config::Mgmt] install_default_skills failed: #{e.class}: #{e.message}"
        []
      end

      private_class_method def self.each_skill_md(opts = {})
        root = opts[:root].to_s.chomp('/')
        return if root.empty? || !Dir.exist?(root)

        Dir.glob(File.join(root, '**', SKILL_ENTRY)).each do |path|
          next unless File.file?(path)
          next if path.include?('/references/')
          next if path.include?('/scripts/')

          rel_dir = File.dirname(path).delete_prefix("#{root}/")
          next if rel_dir.empty? || rel_dir == '.'

          yield path, rel_dir
        end
      end

      private_class_method def self.module_skill_rel?(opts = {})
        rel = opts[:rel].to_s
        rel == 'pwn' || rel.start_with?('pwn/')
      end

      private_class_method def self.copy_missing_references(opts = {})
        ref_src = File.join(opts[:source_dir].to_s, 'references')
        return unless Dir.exist?(ref_src)

        ref_dest = File.join(opts[:dest_dir].to_s, 'references')
        Dir.glob(File.join(ref_src, '**', '*')).each do |from|
          next unless File.file?(from)

          rel = from.delete_prefix("#{ref_src}/")
          to = File.join(ref_dest, rel)
          next if File.file?(to)

          FileUtils.mkdir_p(File.dirname(to))
          FileUtils.cp(from, to)
        end
      end

      private_class_method def self.ingest_skill_md(opts = {})
        skills = opts[:skills]
        entry = opts[:entry].to_s
        rel_dir = opts[:rel_dir].to_s
        return skills unless skills.is_a?(Hash)
        return skills if entry.empty? || rel_dir.empty?

        key = rel_dir.to_sym
        return skills if skills.key?(key)

        dir = File.dirname(entry)
        content = File.read(entry)
        parsed = parse_skill_frontmatter(content: content)
        fm = parsed[:frontmatter]
        desc = (fm['description'] || fm[:description]).to_s.strip
        desc = parsed[:body].to_s.lines.first.to_s.strip.sub(/^#+\s*/, '')[0, 200] if desc.empty?
        fmt = module_skill_rel?(rel: rel_dir) ? :module : :agentskills
        skills[key] = {
          type: :instruction,
          format: fmt,
          path: entry,
          dir: dir,
          content: content,
          description: desc,
          frontmatter: fm,
          references: parse_skill_references(content: content),
          allowed_tools: Array(fm['allowed-tools'] || fm[:'allowed-tools'] || fm['allowed_tools'])
        }
        skills
      end

      # Supported Method Parameters::
      # skills = PWN::Config::Mgmt.load_skills(
      #   pwn_skills_path: 'optional - Path to skills folder.  Defaults to ~/.pwn/skills'
      # )
      #
      # Indexes skill files as data in PWN::AI::Skills. No Ruby is executed:
      #
      #   agentskills.io  →  <root>/**/SKILL.md          (recursive; written by write_skill)
      #   module skills   →  <root>/pwn/**/SKILL.md
      #   legacy flat     →  <root>/<name>.{md,txt,rb,skill,yml,yaml}
      #
      # Entries include type, format, path, dir, content, description, frontmatter
      # and references. SKILL.md entries are instructions even when scripts/ exists.
      # Flat .rb entries retain their source with type: :ruby and loaded: false.
      public_class_method def self.load_skills(opts = {})
        pwn_skills_path = opts[:pwn_skills_path] || (PWN::Config.const_defined?(:Env, false) && PWN::Config::Env.is_a?(Hash) && PWN::Config::Env[:pwn_skills_path]) || self.pwn_skills_path
        FileUtils.mkdir_p(pwn_skills_path) if pwn_skills_path && !Dir.exist?(pwn_skills_path.to_s)

        return {} unless pwn_skills_path && Dir.exist?(pwn_skills_path.to_s)

        skills = SkillCatalog.new(File.realpath(pwn_skills_path))
        each_skill_md(root: pwn_skills_path) do |entry, rel_dir|
          ingest_skill_md(skills: skills, entry: entry, rel_dir: rel_dir)
        end

        # ── legacy flat files (backward-compat shim) ──────────────────────
        Dir.glob(File.join(pwn_skills_path, '*.{rb,md,txt,skill,yml,yaml}')).each do |skill_file|
          key = File.basename(skill_file, '.*').to_sym
          next if skills.key?(key) # directory format wins on collision

          content = File.read(skill_file)
          ext     = File.extname(skill_file).downcase
          parsed  = parse_skill_frontmatter(content: content)
          desc    = parsed[:body].to_s.lines.reject { |l| l.strip.empty? || l.strip.start_with?('#', '---') }.first.to_s.strip
          desc    = parsed[:body].to_s.lines.first.to_s.strip.sub(/^#+\s*/, '')[0, 200] if desc.empty?

          base = {
            format: :legacy,
            path: skill_file,
            dir: pwn_skills_path,
            content: content,
            description: desc,
            frontmatter: parsed[:frontmatter],
            references: parse_skill_references(content: content)
          }

          skills[key] = if ext == '.rb'
                          base.merge(type: :ruby, loaded: false)
                        else
                          base.merge(type: :instruction)
                        end
        end

        PWN::AI.send(:remove_const, :Skills) if PWN::AI.const_defined?(:Skills, false)
        PWN::AI.const_set(:Skills, skills.freeze)
        skills
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      #   path = PWN::Config::Mgmt.pwn_memory_path
      public_class_method def self.pwn_memory_path
        defined?(PWN::AI::Memory) ? PWN::AI::Memory::MEMORY_FILE : File.join(Dir.home, '.pwn', 'memory.json')
      end

      # Supported Method Parameters::
      #   PWN::Config::Mgmt.load_memory
      public_class_method def self.load_memory
        defined?(PWN::AI::Memory) ? PWN::AI::Memory.load : {}
      end

      # Supported Method Parameters::
      #   path = PWN::Config::Mgmt.pwn_sessions_path
      public_class_method def self.pwn_sessions_path
        defined?(PWN::AI::Sessions) ? PWN::AI::Sessions.sessions_dir : File.join(Dir.home, '.pwn', 'sessions')
      end

      # Supported Method Parameters::
      #   path = PWN::Config::Mgmt.pwn_cron_path
      public_class_method def self.pwn_cron_path
        defined?(PWN::AI::Cron) ? PWN::AI::Cron.cron_dir : File.join(Dir.home, '.pwn', 'cron')
      end

      # Author(s):: 0day Inc. <support@0dayinc.com>

      public_class_method def self.authors
        "AUTHOR(S):
          0day Inc. <support@0dayinc.com>
        "
      end

      # Display Usage for this Module

      public_class_method def self.help
        puts "USAGE:
          # Move a stored vault document onto the current module namespaces
          #{self}.relocate_env!(
            document: 'optional - vault Hash to rewrite in place',
            env: 'optional - alias for document',
            template: 'optional - current env template; defaults to env_template'
          )

          # Run env template and return its result
          #{self}.env_template

          # Run default env and return its result
          #{self}.default_env(
            pwn_env_path: 'optional - Path to pwn.yaml file. Defaults to ~/.pwn/pwn.yaml',
            pwn_dec_path: 'optional - Legacy decryptor path; defaults to the vault path plus .decryptor',
            yubikey: 'optional - Explicit hardware opt-in with slot, serial, reader, device_path, connection, timeout selector; no sidecar'
          )

          # Run redact sensitive artifacts and return its result
          #{self}.redact_sensitive_artifacts(
            config: 'optional - Hash to redact sensitive artifacts from.  Defaults to PWN::Config::Env'
          )

          # Run init driver options and return its result
          #{self}.init_driver_options

          # Load the configuration vault and resolve the active AI provider settings
          #{self}.refresh_env(
            pwn_env_path: 'optional - Configuration vault path; defaults to ~/.pwn/pwn.yaml',
            pwn_dec_path: 'optional - Legacy decryptor path; not needed for hardware vaults',
            non_interactive: 'optional - Pass true to skip the prompt for a missing provider API key',
            key: 'optional - Legacy vault key override',
            iv: 'optional - Legacy vault IV override',
            yubikey: 'optional - Hardware selector with slot, serial, reader, device_path, connection, timeout; opts in for new vaults'
          )

          # Run pwn skills path and return its result
          #{self}.pwn_skills_path(
            pwn_env_path: 'optional - Path to pwn.yaml file.  Defaults to ~/.pwn/pwn.yaml'
          )

          # Run sanitize skill name and return its result
          #{self}.sanitize_skill_name(
            name: 'required - binary or identifier name'
          )

          # Run parse skill frontmatter and return its result
          #{self}.parse_skill_frontmatter(
            content: 'optional - content value consumed by #parse_skill_frontmatter'
          )

          # Run parse skill references and return its result
          #{self}.parse_skill_references(
            content: 'optional - content value consumed by #parse_skill_references'
          )

          # Run write skill and return its result
          #{self}.write_skill(
            name: 'required - free-form; sanitised to [a-z0-9-]',
            content: 'required - markdown body (WITHOUT frontmatter)',
            description: 'optional - 1..1024 chars; derived from body when omitted',
            references: 'optional - Array of URLs / CWE / CVE / ATT&CK / NIST ids',
            license: 'optional - SPDX id or free text',
            metadata: 'optional - Hash of arbitrary metadata',
            allowed_tools: 'optional - Array of toolset names',
            pwn_skills_path: 'optional - override skills root (defaults to pwn_skills_path)'
          )

          # Run migrate legacy skills and return its result
          #{self}.migrate_legacy_skills(
            pwn_skills_path: 'optional - override skills root (defaults to pwn_skills_path)',
            delete_legacy: 'optional - remove flat file after migration (default true)'
          )

          # Run default skill names and return its result
          #{self}.default_skill_names(
            source: 'optional - source value consumed by #default_skill_names',
            root: 'optional - root value consumed by #default_skill_names'
          )

          # Run default skills dir and return its result
          #{self}.default_skills_dir

          # Seed bundled skills into ~/.pwn/skills (or pwn_skills_path:)
          #{self}.install_default_skills(
            pwn_skills_path: 'optional - pwn skills path value consumed by #install_default_skills',
            source: 'optional - source value consumed by #install_default_skills'
          )

          # Index skill documents and legacy Ruby source without executing them
          #{self}.load_skills(
            pwn_skills_path: 'optional - Path to skills folder.  Defaults to ~/.pwn/skills'
          )

          # Absolute root of the published skill catalog, or nil if unknown
          #{self}.active_skill_root

          # Run pwn memory path and return its result
          #{self}.pwn_memory_path

          # Run load memory and return its result
          #{self}.load_memory

          # Run pwn sessions path and return its result
          #{self}.pwn_sessions_path

          # Run pwn cron path and return its result
          #{self}.pwn_cron_path

          # Print the AUTHOR(S) string for this module.
          #{self}.authors
        "
        constants.sort
      end
    end
  end
end
