# frozen_string_literal: true

require 'json'

module PWN
  module AI
    module Agent
      module Learning
        # PWN::AI::Agent::Learning::Reflect is the inward-facing counterpart to
        # PWN::AI::Agent::Extrospection. Where Extrospection looks OUTWARD at
        # the world the agent operates in (host state, toolchain, network,
        # threat-intel), Reflect looks INWARD - it lets pwn hand a request to
        # the active AI engine and reflect on its own artifacts, transcripts,
        # findings, code, or decisions.
        #
        # This module is gated by `PWN::Config::Env[:ai][:module_reflection]` so that
        # potentially-sensitive local data is never shipped to a remote LLM
        # unless the operator has explicitly opted in via pwn-vault / config.
        #
        # It is the single choke-point every PWN::AI::Agent::* domain agent
        # (Assembly, BurpSuite, GQRX, HackerOne, SAST, VulnGen, ...) routes
        # through when it wants an LLM opinion on locally-produced data, and
        # it is also what PWN::AI::Agent::Learning::Learning.reflect uses to distill
        # session transcripts into durable PWN::AI::Memory lessons.
        #
        # TEACHER-STUDENT REFLECTION
        # --------------------------
        # When PWN::Config::Env[:ai][:reflect_engine] (or opts[:engine]) names a
        # different provider than :active, Reflect.on temporarily flips
        # :active for the duration of the introspection call. This lets a
        # local Ollama model EXECUTE the task while a frontier model WRITES
        # the durable lessons about it — the local model then reads back
        # distilled reasoning it could never have produced itself.
        #
        # IMPLEMENTATION NOTE
        # -------------------
        # Reflect.on MUST call the engine's text .chat API directly — never
        # Loop.run. Nesting Loop.run re-enters TaskSummarizer/PromptBuilder/
        # auto_introspect and produces SystemStackError at the Pry after_read
        # boundary whenever module_reflection is enabled. A thread-local
        # depth counter still gates re-entrant Reflect.on (e.g. chat_for_plan
        # inside an outer agent turn that also judges/reflects).
        module Reflect
          ENGINE_MODS = {
            openai: 'PWN::AI::Providers::OpenAI',
            grok: 'PWN::AI::Providers::Grok',
            ollama: 'PWN::AI::Providers::Ollama',
            openwebui: 'PWN::AI::Providers::OpenWebUI',
            anthropic: 'PWN::AI::Providers::Anthropic',
            gemini: 'PWN::AI::Providers::Gemini'
          }.freeze

          # Supported Method Parameters::
          # response = PWN::AI::Agent::Learning::Reflect.on(
          #   request: 'required - String - What you want the AI to reflect on',
          #   system_role_content: 'optional - context to set up the model behavior for reflection',
          #   engine: 'optional - override engine for THIS reflection only (Symbol/String); defaults to PWN::Config::Env[:ai][:reflect_engine] || :active',
          #   model: 'optional - override model on the reflection engine for THIS call only; defaults to PWN::Config::Env[:ai][:reflect_model]',
          #   spinner: 'optional - Boolean - Display spinner during operation (default: false)',
          #   suppress_pii_warning: 'optional - Boolean - Suppress PII Warnings (default: false)'
          # )

          public_class_method def self.on(opts = {})
            request = opts[:request]
            raise 'ERROR: request must be provided' if request.nil?

            system_role_content = opts[:system_role_content]
            timeout = opts[:timeout]
            temp = opts[:temp]

            spinner = opts[:spinner] || false

            suppress_pii_warning = opts[:suppress_pii_warning] || false

            response = nil

            ai_module_reflection = PWN::Config::Env[:ai][:module_reflection]

            # Re-entrancy guard: nested Reflect.on (TaskSummarizer inside a
            # Reflect call, Reward.judge during auto_introspect, etc.) returns
            # nil so the outer caller can fall back. Never Loop.run from here.
            return nil if Thread.current[:pwn_reflect_depth].to_i.positive?

            if ai_module_reflection && request.length.positive?
              override = opts[:engine] || PWN::Config::Env.dig(:ai, :reflect_engine)
              model    = opts[:model]  || PWN::Config::Env.dig(:ai, :reflect_model)
              engine   = (override || PWN::Config::Env[:ai][:active]).to_s.downcase.to_sym
              valid_ai_engines = ENGINE_MODS.keys
              raise "ERROR: Unsupported AI engine. Supported engines are: #{valid_ai_engines}" unless valid_ai_engines.include?(engine)

              warn "AI Reflection is enabled.  Ensure #{engine} has been authorized for use and/or requests are sanitized properly." unless suppress_pii_warning
              Thread.current[:pwn_reflect_depth] = Thread.current[:pwn_reflect_depth].to_i + 1
              begin
                response = with_engine(engine: override, model: model) do
                  engine_chat(
                    engine: engine,
                    model: model,
                    request: request.chomp,
                    system_role_content: system_role_content,
                    spinner: spinner,
                    timeout: timeout,
                    temp: temp,
                    quiet: opts[:quiet]
                  )
                end
              ensure
                d = Thread.current[:pwn_reflect_depth].to_i - 1
                if d.positive?
                  Thread.current[:pwn_reflect_depth] = d
                else
                  Thread.current[:pwn_reflect_depth] = nil
                end
              end
            end

            response
          rescue StandardError => e
            raise e
          end

          # Direct provider .chat — never Loop.run (avoids after_read stack blow).
          private_class_method def self.engine_chat(opts = {})
            engine = opts[:engine].to_s.downcase.to_sym
            mod_name = ENGINE_MODS[engine]
            raise "ERROR: Unsupported AI engine: #{engine}" unless mod_name

            mod = Object.const_get(mod_name)
            raise "ERROR: #{mod_name} does not implement .chat" unless mod.respond_to?(:chat)

            chat_opts = {
              request: opts[:request],
              system_role_content: opts[:system_role_content],
              spinner: opts[:spinner]
            }
            chat_opts[:timeout] = opts[:timeout] unless opts[:timeout].nil?
            chat_opts[:temp] = opts[:temp] unless opts[:temp].nil?
            chat_opts[:model] = opts[:model] unless opts[:model].to_s.empty?
            chat_opts[:quiet] = opts[:quiet] unless opts[:quiet].nil?
            mod.chat(chat_opts)
          end

          # Temporarily override PWN::Config::Env[:ai][:active] so engine_chat routes to
          # the teacher engine, restoring afterwards even on raise. No-op when
          # engine is nil/blank or PWN::Config::Env[:ai] is frozen.
          private_class_method def self.with_engine(opts = {})
            engine = opts[:engine].to_s
            model  = opts[:model].to_s
            ai = defined?(PWN::Config::Env) && PWN::Config::Env.is_a?(Hash) ? PWN::Config::Env[:ai] : nil
            return yield if (engine.empty? && model.empty?) || !ai.is_a?(Hash) || ai.frozen?

            eff_engine = engine.empty? ? ai[:active].to_s : engine
            eng_key    = eff_engine.downcase.to_sym
            eng_env    = ai[eng_key].is_a?(Hash) ? ai[eng_key] : nil

            prev_active = ai[:active]
            prev_model  = eng_env ? eng_env[:model] : nil

            ai[:active]      = engine unless engine.empty?
            eng_env[:model]  = model  if eng_env && !eng_env.frozen? && !model.empty?
            begin
              yield
            ensure
              ai[:active]     = prev_active
              eng_env[:model] = prev_model if eng_env && !eng_env.frozen? && !model.empty?
            end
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
              # Run on and return its result
              #{self}.on(
                request: 'required - String - What you want the AI to reflect on',
                system_role_content: 'optional - context to set up the model behavior for reflection',
                engine: 'optional - override engine for THIS reflection only (Symbol/String); defaults to PWN::Config::Env[:ai][:reflect_engine] || :active',
                model: 'optional - override model on the reflection engine for THIS call only; defaults to PWN::Config::Env[:ai][:reflect_model]',
                spinner: 'optional - Boolean - Display spinner during operation (default: false)',
                suppress_pii_warning: 'optional - Boolean - Suppress PII Warnings (default: false)',
                timeout: 'optional - seconds to wait before giving up',
                temp: 'optional - temp value consumed by #on',
                quiet: 'optional - quiet value consumed by #on'
              )

              # Print the AUTHOR(S) string for this module.
              #{self}.authors
            "
            constants.sort
          end
        end
      end
    end
  end
end
