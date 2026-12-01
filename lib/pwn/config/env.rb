# frozen_string_literal: true

module PWN
  module Config
    # Loaded operator settings. Hash access stays on this module so existing
    # PWN::Config::Env[:ai] and .dig calls keep working. The redacted copy is
    # the nested constant PWN::Config::Env::Redacted. Do not remove_const this
    # module or const_set a Hash over it.
    module Env
      class << self
        def [](key)
          store[key]
        end

        def []=(key, value)
          store[key] = value
        end
      end

      HASH_METHODS = %i[dig merge delete replace].freeze

      # dig reads its first key through [] so both forms always see the same value.
      define_singleton_method(:dig) do |key, *rest|
        return nil unless store.is_a?(Hash)

        value = self[key]
        rest.empty? ? value : { key => value }.dig(key, *rest)
      end

      define_singleton_method(:merge) do |other|
        store.merge(other)
      end

      define_singleton_method(:delete) do |key|
        store.delete(key)
      end

      define_singleton_method(:replace) do |other|
        if store.nil?
          install(store: other)
        else
          store.replace(other)
        end
        self
      end

      define_singleton_method(:is_a?) do |mod|
        return true if mod == Hash && store.is_a?(Hash)

        Module.instance_method(:is_a?).bind_call(self, mod)
      end

      define_singleton_method(:kind_of?) do |mod|
        is_a?(mod)
      end

      define_singleton_method(:respond_to?) do |name, include_all = false|
        return false if store.nil? && (HASH_METHODS.include?(name.to_sym) || %i[[] []=].include?(name.to_sym))
        return true if Module.instance_method(:respond_to?).bind_call(self, name, include_all)

        !store.nil? && store.respond_to?(name, include_all)
      end

      define_singleton_method(:method_missing) do |name, *args, **kwargs, &block|
        raise NoMethodError, "undefined method `#{name}' for PWN::Config::Env" unless store.respond_to?(name)

        store.public_send(name, *args, **kwargs, &block)
      end

      private_class_method def self.store
        @store
      end

      # Replace the loaded settings hash without removing this module.
      public_class_method def self.install(opts = {})
        store = opts.fetch(:store)
        @store = store
        store
      end

      # Store the redacted copy at PWN::Config::Env::Redacted.
      public_class_method def self.install_redacted(opts = {})
        redacted = opts.fetch(:redacted)
        remove_const(:Redacted) if const_defined?(:Redacted, false)
        const_set(:Redacted, redacted)
        redacted
      end

      # Return the loaded settings hash for callers that need a real Hash.
      public_class_method def self.to_h
        @store
      end

      # Author(s):: 0day Inc. <support@0dayinc.com>

      public_class_method def self.authors
        "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
      end

      public_class_method def self.help
        puts "USAGE:
          # Replace the loaded settings hash. Existing callers keep using [] and dig.
          #{self}.install(
            store: 'required - Hash of operator settings, frozen or mutable'
          )

          # Store the redacted settings hash on this module as Redacted.
          #{self}.install_redacted(
            redacted: 'required - Hash with sensitive values replaced'
          )

          # Return the loaded settings hash for callers that need a real Hash.
          #{self}.to_h

          # Print the AUTHOR(S) string for this module.
          #{self}.authors
        "
        constants.sort
      end
    end
  end
end
