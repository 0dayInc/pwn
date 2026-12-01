# frozen_string_literal: true

require 'curses'
require 'yaml'
require 'json'
require 'base64'
require 'pry'
require 'reline'
require 'io/wait'
require 'io/console'
require 'mqtt'

module PWN
  module Runtime
    module REPL
      # pwn-mesh REPL mode.
      module Mesh
        # Register Pry commands for this REPL mode.
        public_class_method def self.add_commands
          Pry::Commands.create_command 'pwn-mesh' do
            description 'Communicate with Meshtastic network within pwn REPL.'

            def process
              pi = pry_instance
              # meshtastic is a *setup-managed* gem (see pwn.gemspec / PWN::Setup):
              # its rubygems.org releases carry `required_ruby_version >= 4.0`, so
              # it cannot be a hard runtime dependency while pwn supports ruby 3.3+.
              begin
                require 'meshtastic'
              rescue LoadError => e
                output.puts "pwn-mesh unavailable: #{e.message}"
                output.puts "  meshtastic requires ruby >= 4.0 (running #{RUBY_VERSION})." if Gem::Version.new(RUBY_VERSION) < Gem::Version.new('4.0.0')
                output.puts '  Run: `pwn setup --profile full` (or `gem install meshtastic`) on ruby >= 4.0.'
                return
              end

              pi.config.pwn_mesh = true
              pi.config.pwn_ai = false
              pi.config.pwn_asm = false
              meshtastic_env = PWN::Config::Env.dig(:runtime, :repl, :mesh) || {}

              PWN.send(:remove_const, :MeshTxEchoThread) if PWN.const_defined?(:MeshTxEchoThread)
              PWN.send(:remove_const, :MqttObj) if PWN.const_defined?(:MqttObj)
              PWN.send(:remove_const, :MeshObj) if PWN.const_defined?(:MeshObj)
              PWN.send(:remove_const, :MeshRxHeaderWin) if PWN.const_defined?(:MeshRxHeaderWin)
              PWN.send(:remove_const, :MeshRxBodyWin) if PWN.const_defined?(:MeshRxBodyWin)
              PWN.send(:remove_const, :MeshTxWin) if PWN.const_defined?(:MeshTxWin)
              PWN.send(:remove_const, :MeshMutex) if PWN.const_defined?(:MeshMutex)
              PWN.send(:remove_const, :MqttSubThread) if PWN.const_defined?(:MqttSubThread)
              PWN.send(:remove_const, :MeshSubThread) if PWN.const_defined?(:MeshSubThread)
              PWN.send(:remove_const, :MeshTransport) if PWN.const_defined?(:MeshTransport)
              PWN.send(:remove_const, :MeshTxPrompt) if PWN.const_defined?(:MeshTxPrompt)
              PWN.send(:remove_const, :MeshTxEpoch) if PWN.const_defined?(:MeshTxEpoch)
              PWN.send(:remove_const, :MeshTxBlank) if PWN.const_defined?(:MeshTxBlank)
              PWN.send(:remove_const, :MeshLastSubmit) if PWN.const_defined?(:MeshLastSubmit)
              PWN.send(:remove_const, :MeshRxState) if PWN.const_defined?(:MeshRxState)
              if PWN.const_defined?(:MeshTerm)
                PWN::MeshTerm.close if PWN::MeshTerm.respond_to?(:close) && !PWN::MeshTerm.closed?
                PWN.send(:remove_const, :MeshTerm)
              end

              begin
                mesh_obj = PWN::Runtime::REPL.send(:mesh_connect, env: meshtastic_env)
              rescue StandardError => e
                output.puts "pwn-mesh unavailable: #{e.class}: #{e.message}"
                pi.config.pwn_mesh = false
                return
              end
              PWN.const_set(:MeshObj, mesh_obj)
              PWN.const_set(:MqttObj, mesh_obj)

              active_channel = meshtastic_env[:channel][:active].to_s.to_sym
              channel_env = meshtastic_env[:channel][active_channel]
              psk = channel_env[:psk]
              region = channel_env[:region]
              topic = channel_env[:topic]
              channel_num = channel_env[:channel_num]
              link = PWN::Runtime::REPL.send(:mesh_link_label, env: meshtastic_env)

              # Dup the terminal before curses and before stdout is captured.
              # pwn-ai keeps that dup as @source and reads winsize from it in draw.
              term = $stdin.dup if $stdin.respond_to?(:tty?) && $stdin.tty?
              PWN.const_set(:MeshTerm, term) if term

              # Init ncurses UI (idempotent) with separate RX (top) and TX (bottom) panes
              Curses.init_screen
              PWN.const_set(:MeshCurses, true)
              Curses.curs_set(0)
              Curses.noecho
              Curses.cbreak
              Curses.crmode
              Curses.ESCDELAY = 0
              Curses.start_color
              Curses.use_default_colors
              PWN::Runtime::REPL::PALETTE.each_with_index do |name, index|
                Curses.init_pair(index + 1, Curses.const_get("COLOR_#{name.upcase}"), -1)
              end
              Curses.mousemask(Curses::BUTTON1_CLICKED | Curses::BUTTON1_PRESSED) if Curses.respond_to?(:mousemask)

              PWN.const_set(:MeshColors, [Mesh.tone(role: :title), Mesh.tone(role: :status), Mesh.tone(role: :warning)])
              PWN.const_set(:MeshLastColor, Mesh.tone(role: :title))

              layout = PWN::Runtime::REPL.send(:mesh_layout, lines: Curses.lines, cols: Curses.cols)
              mesh_tx_rows = layout[:tx]
              mesh_header_rows = layout[:header]
              body_height = layout[:body]
              rx_header_win = Curses::Window.new(mesh_header_rows, Curses.cols, 0, 0)
              rx_header_win.scrollok(false)
              rx_header_win.nodelay = true
              PWN::Runtime::REPL.send(:mesh_box!, win: rx_header_win)
              rx_header_win.attron(PWN::Runtime::REPL.mesh_pair(:header) | Curses::A_BOLD)
              rx_header = " pwn.mesh  #{link}  #{region}/#{topic}  ch #{channel_num} "
              inner_cols = [Curses.cols - 2, 1].max
              rx_header_win.setpos(1, 1)
              rx_header_win.addstr(rx_header[0, inner_cols].to_s.ljust(inner_cols))
              rx_header_win.attroff(PWN::Runtime::REPL.mesh_pair(:header) | Curses::A_BOLD)
              rx_header_win.refresh
              PWN.const_set(:MeshRxHeaderWin, rx_header_win)

              body_start_row = mesh_header_rows
              conv_cols = layout[:conversation]
              frame = Curses::Window.new(body_height, conv_cols, body_start_row, 0)
              PWN::Runtime::REPL.send(:mesh_box!, win: frame)
              frame.setpos(0, 2)
              frame.attron(PWN::Runtime::REPL.mesh_pair(:title) | Curses::A_BOLD)
              frame.addstr(' CONVERSATION ')
              frame.attroff(PWN::Runtime::REPL.mesh_pair(:title) | Curses::A_BOLD)
              frame.refresh
              PWN.const_set(:MeshRxFrameWin, frame)
              rx_body_win = Curses::Window.new(
                [body_height - 2, 1].max,
                [conv_cols - 4, 1].max,
                body_start_row + (body_height > 2 ? 1 : 0),
                conv_cols > 4 ? 2 : 0
              )
              rx_body_win.scrollok(true)
              rx_body_win.nodelay = true
              rx_body_win.refresh
              PWN.const_set(:MeshRxBodyWin, rx_body_win)
              if layout[:details] >= 8
                sndr_h = [body_height / 2, 1].max
                rcvr_h = [body_height - sndr_h, 1].max
                sndr = Curses::Window.new(sndr_h, layout[:details], body_start_row, conv_cols)
                rcvr = Curses::Window.new(rcvr_h, layout[:details], body_start_row + sndr_h, conv_cols)
                [sndr, rcvr].each do |pane|
                  pane.scrollok(false)
                  pane.nodelay = true
                end
                PWN.const_set(:MeshSndrWin, sndr)
                PWN.const_set(:MeshRcvrWin, rcvr)
                PWN::Runtime::REPL.send(:mesh_paint_details)
              end

              tx_win = Curses::Window.new(mesh_tx_rows, Curses.cols, layout[:tx_top], 0)
              tx_win.scrollok(false)
              tx_win.nodelay = true
              PWN::Runtime::REPL.send(:mesh_box!, win: tx_win)
              tx_win.refresh

              PWN.const_set(:MeshTxWin, tx_win)
              PWN.const_set(:MeshMutex, Mutex.new)

              # Curses owns input and rendering until this command returns to Pry.
              PWN.const_set(:MeshEvents, SizedQueue.new(1000))
              PWN::Runtime::REPL.send(:mesh_capture_output, run: proc {
                PWN::Runtime::REPL.send(:mesh_start_rx!, env: meshtastic_env, obj: mesh_obj)
                PWN::Runtime::REPL.send(:mesh_refresh_ui!, env: meshtastic_env)
                PWN::Runtime::REPL.send(:mesh_ui_puts, text: 'Ready. /menu opens settings. Incoming channel messages appear here.')
                PWN::Runtime::REPL.send(:mesh_console_loop, pry: pi)
              })
            rescue StandardError => e
              raise e
            ensure
              if PWN.const_defined?(:MeshTerm)
                PWN::MeshTerm.close if PWN::MeshTerm.respond_to?(:close) && !PWN::MeshTerm.closed?
                PWN.send(:remove_const, :MeshTerm)
              end
              PWN::Runtime::REPL.leave_special_mode!(pry: pi) if pi&.config&.pwn_mesh
            end
          end
        end
        PWN_MESH_TRANSPORTS = %i[serial bluetooth tcp mqtt].freeze
        # meshtastic 0.0.184 Data#to_h omits empty payload bytes, and an
        # unknown PortNum stays an integer (51 is not in the enum). That is
        # not an undecodable application payload. Bytes on an unsupported
        # port still warn.
        EMPTY_DATA_DECODER = Module.new do
          define_method(:decode_payload) do |opts = {}|
            payload = opts[:payload]
            return nil if payload.nil? || payload == ''

            super(opts)
          end
        end

        # Author(s):: 0day Inc. <support@0dayinc.com>

        public_class_method def self.authors
          "AUTHOR(S):
            0day Inc. <support@0dayinc.com>
          "
        end

        # Resolve pwn-mesh TUI colors from runtime.repl.mesh.theme.
        public_class_method def self.theme(opts = {})
          configured = if opts.key?(:theme)
                         opts[:theme]
                       elsif defined?(PWN::Config::Env)
                         PWN::Config::Env.dig(:runtime, :repl, :mesh, :theme)
                       end
          defaults = defined?(PWN::Config::Mgmt) ? PWN::Config::Mgmt.env_template.dig(:runtime, :repl, :mesh, :theme) : {}
          PWN::Runtime::REPL.send(:resolve_theme, defaults: defaults, configured: configured)
        end

        # Supported Method Parameters::
        # pair = PWN::Runtime::REPL::Mesh.tone(
        #   role: 'required - theme role such as :title, :status, :warning, :notice or :value'
        # )
        public_class_method def self.tone(opts = {})
          PWN::Runtime::REPL.send(:theme_tone, theme: theme, role: opts[:role])
        end

        # Display usage for this module.

        public_class_method def self.help
          puts "USAGE:
            # Register the pwn-mesh Pry command.
            #{self}.add_commands

            # Curses arrow-key picker for pwn-mesh channel, transport, and device lists.
            #{self}.mesh_menu_pick(
              title: 'optional - window title drawn on the boxed curses menu',
              items: 'required - Array of selectable strings such as channel names',
              current: 'optional - currently selected item to highlight',
              getch: 'optional - proc returning the next key so specs can drive the menu without a TTY'
            )

            # Clear the pwn-mesh TX buffer after a slash command or sent mesh line.
            #{self}.mesh_reset_input!(
              pry: 'optional - Pry instance whose Reline/line_buffer should be emptied',
              submitted: 'optional - the line that was just accepted so the TX pane can hide it'
            )

            # Curses overlay rows for the pwn-mesh slash menu while typing a leading slash.
            #{self}.pwn_mesh_menu_rows(
              line: 'optional - current TX buffer; leading slash lists matching mesh commands'
            )

            # TAB hits for pwn-mesh slash menus (commands, named channels, transports, devices).
            #{self}.pwn_mesh_complete(
              target: 'required - token Reline is completing in pwn-mesh',
              line: 'optional - full line buffer so /channel P<TAB> can list named channels'
            )

            # Install Reline dropdown for pwn-mesh slash commands.
            #{self}.install_pwn_mesh_completer!(
              pry: 'optional - Pry instance stored for mesh TAB completion'
            )

            # Run a leading-slash pwn-mesh command locally instead of sending it as mesh text.
            #{self}.pwn_mesh_dispatch_slash!(
              request: 'optional - full line such as /channel list or /transport serial',
              pry: 'optional - Pry instance used by /back to leave pwn-mesh'
            )

            # Write runtime.repl.mesh from the live Env into the encrypted pwn.yaml vault.
            #{self}.persist_mesh_env(
              mesh: 'optional - meshtastic Hash to persist (defaults to PWN::Config::Env runtime.repl.mesh)'
            )

            # Resolve pwn-mesh TUI colors from runtime.repl.mesh.theme.
            #{self}.theme(
              theme: 'optional - role to color-name map; unknown names keep the default'
            )

            # Curses pair index for one pwn-mesh theme role.
            #{self}.tone(
              role: 'required - theme role such as :title, :status, :warning, :notice or :value'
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

# Meshtastic transport for pwn-mesh: auto (probe order) or a pinned kind.
class << PWN::Runtime::REPL # rubocop:disable Metrics/ClassLength
  def mesh_transport(opts = {})
    env = opts[:env] || {}
    name = (env[:transport] || env['transport'] || :auto).to_s.downcase.to_sym
    return :auto if name.empty? || name == :auto
    return name if PWN::Runtime::REPL::Mesh::PWN_MESH_TRANSPORTS.include?(name)

    :auto
  end

  # Live radio kind after connect (MeshTransport) or the pinned / first-probe kind.
  def mesh_bound_transport(opts = {})
    env = opts[:env] || {}
    if PWN.const_defined?(:MeshTransport)
      live = PWN.const_get(:MeshTransport).to_s.downcase.to_sym
      return live if PWN::Runtime::REPL::Mesh::PWN_MESH_TRANSPORTS.include?(live)
    end

    t = mesh_transport(env: env)
    t == :auto ? PWN::Runtime::REPL::Mesh::PWN_MESH_TRANSPORTS.first : t
  end

  # Row counts for header, CONVERSATION, and COMPOSE so the TUI fits the terminal.
  def mesh_layout(opts = {})
    lines = opts[:lines]
    cols = opts[:cols]
    lines = lines.nil? ? Curses.lines : Integer(lines)
    cols = cols.nil? ? Curses.cols : Integer(cols)
    lines = 1 if lines < 1
    cols = 1 if cols < 1
    header = 5
    tx = 5
    min_header = 3
    min_tx = 3
    min_body = 3
    details = cols >= 80 ? 32 : 0
    details = 0 if details.positive? && cols - details < 24
    body = lines - header - tx
    while body < min_body && header > min_header
      header -= 1
      body = lines - header - tx
    end
    while body < min_body && tx > min_tx
      tx -= 1
      body = lines - header - tx
    end
    body = [body, 1].max
    overflow = header + body + tx - lines
    body -= overflow if overflow.positive? && body > 1
    body = 1 if body < 1
    {
      header: header,
      body: body,
      tx: tx,
      cols: cols,
      conversation: cols - details,
      details: details,
      tx_top: header + body
    }
  end

  def mesh_drop_win(opts = {})
    name = opts[:name]
    return unless name && PWN.const_defined?(name)

    win = PWN.const_get(name)
    win.close if win.respond_to?(:close)
    PWN.send(:remove_const, name)
  end

  # Keep the same curses windows. Closing them and refreshing a cleared
  # stdscr is what blanks the TUI. pwn-ai erases one screen and redraws it.
  def mesh_place_win(opts = {})
    name = opts[:name]
    height = [Integer(opts[:height]), 1].max
    width = [Integer(opts[:width]), 1].max
    top = Integer(opts[:top])
    left = Integer(opts[:left])
    win = PWN.const_defined?(name) ? PWN.const_get(name) : nil
    ready = PWN.const_defined?(:MeshCurses) && PWN::MeshCurses == true
    if win.nil?
      return nil unless ready

      win = Curses::Window.new(height, width, top, left)
      PWN.const_set(name, win)
    elsif win.respond_to?(:resize) && win.respond_to?(:move)
      win.resize(height, width)
      win.move(top, left)
      win.erase if win.respond_to?(:erase)
    else
      mesh_drop_win(name: name)
      return nil unless ready

      win = Curses::Window.new(height, width, top, left)
      PWN.const_set(name, win)
    end
    win.scrollok(opts[:scroll]) if opts.key?(:scroll) && win.respond_to?(:scrollok)
    win.nodelay = true if win.respond_to?(:nodelay=)
    win
  end

  def mesh_sync_screen
    screen = Curses.stdscr if Curses.respond_to?(:stdscr)
    screen.erase if screen.respond_to?(:erase)
    screen.noutrefresh if screen.respond_to?(:noutrefresh)
    %i[MeshRxHeaderWin MeshRxFrameWin MeshRxBodyWin MeshSndrWin MeshRcvrWin MeshTxWin].each do |name|
      next unless PWN.const_defined?(name)

      win = PWN.const_get(name)
      win.touch if win.respond_to?(:touch)
      win.noutrefresh if win.respond_to?(:noutrefresh)
    end
    Curses.doupdate if Curses.respond_to?(:doupdate)
  end

  # pwn-ai draw: winsize on the terminal dup, then resizeterm, then a full redraw.
  # mesh_capture_output has replaced $stdout with a pipe by the time this runs.
  def mesh_apply_resize(opts = {})
    return if opts[:getch].is_a?(Proc)

    changed = false
    if PWN.const_defined?(:MeshTerm)
      source = PWN::MeshTerm
      if source.respond_to?(:winsize) && (!source.respond_to?(:tty?) || source.tty?)
        rows, columns = source.winsize
        changed = rows.to_i.positive? && columns.to_i.positive? && [rows, columns] != [Curses.lines, Curses.cols]
        Curses.resizeterm(rows, columns) if changed
      end
    end
    mesh_relayout!(lines: rows, cols: columns) if changed
    mesh_relayout! if !changed && opts[:force]
  rescue StandardError => e
    begin
      mesh_ui_puts(text: "Resize failed: #{e.class}: #{e.message}")
    rescue StandardError
      nil
    end
  end

  def mesh_relayout!(opts = {})
    lines = opts.key?(:lines) ? Integer(opts[:lines]) : Curses.lines
    cols = opts.key?(:cols) ? Integer(opts[:cols]) : Curses.cols
    layout = mesh_layout(lines: lines, cols: cols)
    body_start = layout[:header]
    conv = layout[:conversation]
    mesh_place_win(name: :MeshRxHeaderWin, height: layout[:header], width: layout[:cols], top: 0, left: 0, scroll: false)
    frame = mesh_place_win(name: :MeshRxFrameWin, height: layout[:body], width: conv, top: body_start, left: 0, scroll: false)
    mesh_box!(win: frame) if frame
    mesh_place_win(
      name: :MeshRxBodyWin,
      height: [layout[:body] - 2, 1].max,
      width: [conv - 4, 1].max,
      top: body_start + (layout[:body] > 2 ? 1 : 0),
      left: conv > 4 ? 2 : 0,
      scroll: true
    )
    if layout[:details] >= 8
      sndr_h = [layout[:body] / 2, 1].max
      mesh_place_win(name: :MeshSndrWin, height: sndr_h, width: layout[:details], top: body_start, left: conv, scroll: false)
      mesh_place_win(
        name: :MeshRcvrWin,
        height: [layout[:body] - sndr_h, 1].max,
        width: layout[:details],
        top: body_start + sndr_h,
        left: conv,
        scroll: false
      )
    else
      mesh_drop_win(name: :MeshSndrWin)
      mesh_drop_win(name: :MeshRcvrWin)
    end
    tx = mesh_place_win(name: :MeshTxWin, height: layout[:tx], width: layout[:cols], top: layout[:tx_top], left: 0, scroll: false)
    if tx
      tx.keypad(true) if tx.respond_to?(:keypad)
      tx.timeout = 100 if tx.respond_to?(:timeout=)
    end
    PWN.const_set(:MeshMutex, Mutex.new) unless PWN.const_defined?(:MeshMutex)
    state = PWN.const_defined?(:MeshRxState) ? PWN::MeshRxState : nil
    mesh_set_focus(focus: :conversation) if state.is_a?(Hash) && %i[sndr rcvr].include?(state[:focus]) && !mesh_side_panes?
    mesh_refresh_ui!
    if state.is_a?(Hash)
      state.delete(:details_signature)
      state[:side_scroll] = { sndr: 0, rcvr: 0 }
      mesh_reveal_selected
    end
    if state.is_a?(Hash) && Array(state[:rows]).any?
      mesh_repaint_rx_rows(rows: state[:rows])
    else
      mesh_repaint_conversation
    end
    mesh_paint_details
    mesh_paint_focus_titles
    mesh_sync_screen
  end

  # Explicit Unicode avoids ACS falling back to ASCII on some terminals.
  def mesh_pair(role)
    Curses.color_pair(PWN::Runtime::REPL::Mesh.tone(role: role))
  end

  def mesh_box!(opts = {})
    win = opts[:win]
    width = win.maxx
    height = win.maxy
    return win if width < 2 || height < 2

    frame = lambda do
      win.setpos(0, 0)
      win.addstr("╭#{'─' * (width - 2)}╮")
      (1...(height - 1)).each do |row|
        win.setpos(row, 0)
        win.addstr('│')
        win.setpos(row, width - 1)
        win.addstr('│')
      end
      win.setpos(height - 1, 0)
      win.addstr("╰#{'─' * (width - 2)}╯")
    end
    if win.respond_to?(:attron)
      win.attron(mesh_pair(:border)) { frame.call }
    else
      frame.call
    end
    win
  end

  # Region is an opaque broker path and may contain multiple components.
  def mesh_mqtt_region(opts = {})
    raw = opts[:region].to_s
    if raw.empty?
      mqtt = (opts[:env] || {})[:mqtt] || {}
      raw = mqtt[:region].to_s
    end
    raw.empty? ? 'US' : raw
  end

  # Human-readable link for the pwn-mesh RX header.
  def mesh_mqtt_topic(opts = {})
    env = opts[:env] || mesh_env_hash
    active = env.dig(:channel, :active).to_s
    topic = opts[:topic].to_s
    topic = "2/e/#{active}/#" if topic.empty? && !active.empty?
    topic = topic.sub(%r{/e/#\z}, "/e/#{active}/#") unless active.empty?
    topic
  end

  def mesh_active_psks(opts = {})
    env = opts[:env] || mesh_env_hash
    active = env.dig(:channel, :active).to_s
    slot = env.dig(:channel, active.to_sym) || {}
    topic = mesh_mqtt_topic(env: env, topic: slot[:topic])
    name = topic.split('/')[-2]
    name = active if name.to_s.empty? || name == 'e'
    { name.to_sym => slot[:psk] }
  end

  def mesh_device_channel_meta(opts = {})
    obj = opts[:obj]
    return {} unless obj.is_a?(Hash)

    rows = if obj[:rx_mutex]
             obj[:rx_mutex].synchronize { Array(obj[:proto_data]).dup }
           else
             Array(obj[:proto_data])
           end
    by_index = {}
    rows.each do |row|
      ch = row.is_a?(Hash) ? (row[:channel] || row['channel']) : nil
      ch = row if ch.nil? && row.is_a?(Hash) && (row[:settings] || row['settings'])
      ch = ch.to_h if !ch.is_a?(Hash) && ch.respond_to?(:to_h)
      next unless ch.is_a?(Hash)

      role = (ch[:role] || ch['role']).to_s.downcase
      idx = (ch[:index] || ch['index'] || 0).to_i
      next unless (0..7).cover?(idx)

      # Protobuf omits the default DISABLED role from to_h.
      if role.empty? || %w[disabled 0].include?(role)
        by_index.delete(idx)
        next
      end

      settings = ch[:settings] || ch['settings'] || {}
      settings = settings.to_h if !settings.is_a?(Hash) && settings.respond_to?(:to_h)
      settings = {} unless settings.is_a?(Hash)
      by_index[idx] = {
        name: (settings[:name] || settings['name']).to_s.strip,
        psk: (settings[:psk] || settings['psk']).to_s
      }
    end
    by_index
  end

  def mesh_device_channels(opts = {})
    return {} unless opts.is_a?(Hash)

    mesh_device_channel_meta(obj: opts[:obj]).transform_values { |row| row[:name].to_s }
  end

  def mesh_radio_channel(opts = {})
    return unless opts.is_a?(Hash)

    env = opts[:env] || mesh_env_hash
    name = opts[:name].to_s
    name = env.dig(:channel, :active).to_s if name.empty?
    return if name.empty?

    mesh_radio_index_for_name(env: env, obj: opts[:obj], name: name)
  end

  def mesh_radio_index_for_name(opts = {})
    return unless opts.is_a?(Hash)

    name = opts[:name].to_s
    return if name.empty?

    env = opts[:env] || mesh_env_hash
    slot = env.dig(:channel, name.to_sym) || env.dig(:channel, name) || {}
    index = slot[:radio_index] if slot.is_a?(Hash)
    obj = opts[:obj]
    obj = PWN.const_get(:MeshObj) if obj.nil? && PWN.const_defined?(:MeshObj)
    if index.nil?
      wanted = name.downcase
      named = mesh_device_channels(obj: obj).select do |_idx, ch_name|
        n = ch_name.to_s.downcase
        n == wanted || (wanted == 'longfast' && n.empty?)
      end
      index = named.keys.max
    end
    if index.nil?
      found = mesh_unassigned_slot_map(env: env, obj: obj).find do |_i, ch_name|
        ch_name.to_s.downcase == wanted
      end
      index = found&.first
    end
    n = slot[:channel_num] if slot.is_a?(Hash)
    index = n if index.nil? && n.is_a?(Integer) && (0..7).cover?(n)
    return if index.nil?

    index = Integer(index)
    return unless (0..7).cover?(index)

    index
  end

  def mesh_channel_name_for_index(opts = {})
    return '' unless opts.is_a?(Hash)

    idx = opts[:index]
    return '' if idx.nil?

    idx = Integer(idx)
    return '' unless (0..7).cover?(idx)

    env = opts[:env] || mesh_env_hash
    obj = opts[:obj]
    obj = PWN.const_get(:MeshObj) if obj.nil? && PWN.const_defined?(:MeshObj)
    meta = mesh_device_channel_meta(obj: obj)
    name = meta.dig(idx, :name).to_s.strip
    return name unless name.empty?

    ch = env[:channel] || {}
    ch.each do |key, val|
      next if key.to_s == 'active'
      next unless val.is_a?(Hash)
      next if val[:radio_index].nil?
      return key.to_s if val[:radio_index].to_i == idx
    end
    psk_name = mesh_env_channel_name_for_psk(env: env, psk: meta.dig(idx, :psk))
    return psk_name unless psk_name.empty?
    return '' unless meta.dig(idx, :psk).to_s.empty?

    mesh_unassigned_slot_map(env: env, obj: obj)[idx].to_s
  end

  def mesh_unassigned_slot_map(opts = {})
    return {} unless opts.is_a?(Hash)

    env = opts[:env] || mesh_env_hash
    obj = opts[:obj]
    obj = PWN.const_get(:MeshObj) if obj.nil? && PWN.const_defined?(:MeshObj)
    meta = mesh_device_channel_meta(obj: obj)
    claimed_idx = []
    claimed_names = []
    meta.each do |i, info|
      n = info[:name].to_s.strip
      next if n.empty?

      claimed_idx << i
      claimed_names << n.downcase
    end
    ch = env[:channel] || {}
    ch.each do |key, val|
      next if key.to_s == 'active'
      next unless val.is_a?(Hash)
      next if val[:radio_index].nil?

      claimed_idx << val[:radio_index].to_i
      claimed_names << key.to_s.downcase
    end
    meta.each do |i, info|
      n = mesh_env_channel_name_for_psk(env: env, psk: info[:psk])
      claimed_idx << i unless info[:psk].to_s.empty?
      next if n.empty?

      claimed_idx << i
      claimed_names << n.downcase
    end
    unnamed = ([0] + meta.keys).uniq.sort - claimed_idx.uniq
    names = mesh_channel_names(env: env)
    encrypted, rest = names.partition do |n|
      mesh_channel_securely_encrypted?(env: env, channel: n)
    end
    unclaimed = (encrypted + rest).reject { |n| claimed_names.include?(n.downcase) }
    unnamed.zip(unclaimed).to_h.compact
  end

  def mesh_psk_b64(opts = {})
    raw = opts[:psk].to_s
    return '' if raw.empty?
    return raw if raw.match?(%r{\A[A-Za-z0-9+/]+=*\z}) && (raw.length % 4).zero?

    Base64.strict_encode64(raw)
  end

  def mesh_psk_same?(opts = {})
    return false unless opts.is_a?(Hash)

    left = mesh_psk_b64(psk: opts[:left])
    right = mesh_psk_b64(psk: opts[:right])
    !left.empty? && left == right
  end

  def mesh_env_channel_name_for_psk(opts = {})
    return '' unless opts.is_a?(Hash)

    psk = opts[:psk].to_s
    return '' if psk.empty?

    env = opts[:env] || mesh_env_hash
    ch = env[:channel] || {}
    found = ch.select do |key, val|
      key.to_s != 'active' && val.is_a?(Hash) && mesh_psk_same?(left: psk, right: val[:psk])
    end
    found.size == 1 ? found.keys.first.to_s : ''
  end

  def mesh_whitelist_name_for_index(opts = {})
    return '' unless opts.is_a?(Hash)

    idx = opts[:index]
    return '' if idx.nil?

    idx = Integer(idx)
    return '' unless (0..7).cover?(idx)

    env = opts[:env] || mesh_env_hash
    meta = mesh_device_channel_meta(obj: opts[:obj])
    return '' if !meta.dig(idx, :psk).to_s.empty? && mesh_channel_name_for_index(env: env, obj: opts[:obj], index: idx).empty?

    found = Array(env[:ai_whitelist]).find do |entry|
      n = entry.to_s
      next if n.empty?

      mesh_radio_index_for_name(env: env, obj: opts[:obj], name: n) == idx
    end
    found.to_s
  end

  def mesh_channel_name_from_topic(opts = {})
    return '' unless opts.is_a?(Hash)

    topic = opts[:topic].to_s
    return '' if topic.empty?

    seg = topic.split('/').each_cons(2).find { |a, b| a == 'e' && b && b != '#' }
    seg ? seg.last.to_s : ''
  end

  def mesh_link_label(opts = {})
    env = opts[:env] || {}
    case mesh_bound_transport(env: env)
    when :serial
      (env[:serial] || {})[:port].to_s
    when :bluetooth
      (env[:bluetooth] || {})[:address].to_s
    when :tcp
      tcp = env[:tcp] || {}
      "#{tcp[:host]}:#{tcp[:port]}"
    else
      mqtt = env[:mqtt] || {}
      "#{mqtt[:host]}:#{mqtt[:port]}"
    end
  end

  # Open one Meshtastic backend (serial, bluetooth, tcp, or mqtt).
  def mesh_connect_one(opts = {})
    env = opts[:env] || {}
    case opts[:transport]
    when :serial
      serial = env[:serial] || {}
      obj = Meshtastic::Serial.connect(
        block_dev: serial[:port],
        baud: serial[:baud],
        data_bits: serial[:bits],
        stop_bits: serial[:stop],
        parity: serial[:parity]
      )
      Meshtastic::Serial.wait_for_config(serial_obj: obj, timeout: 10)
      obj
    when :bluetooth
      obj = Meshtastic::Bluetooth.connect(address: (env[:bluetooth] || {})[:address])
      Meshtastic::Bluetooth.wait_for_config(bluetooth_obj: obj, timeout: 30)
      obj
    when :tcp
      tcp = env[:tcp] || {}
      obj = Meshtastic::TCP.connect(host: tcp[:host], port: tcp[:port])
      Meshtastic::TCP.wait_for_config(tcp_obj: obj, timeout: 10)
      obj
    else
      mqtt = env[:mqtt] || {}
      kwargs = {
        host: mqtt[:host],
        port: mqtt[:port],
        tls: mesh_mqtt_tls?(tls: mqtt[:tls]),
        username: mqtt[:user],
        password: mqtt[:pass]
      }
      kwargs[:client_id] = mqtt[:client_id] unless mqtt[:client_id].to_s.empty?
      kwargs[:keep_alive] = mqtt[:keep_alive] unless mqtt[:keep_alive].nil?
      kwargs[:ack_timeout] = mqtt[:ack_timeout] unless mqtt[:ack_timeout].nil?
      mesh_mqtt_connect(options: kwargs)
    end
  rescue StandardError, Interrupt => e
    begin
      mesh_disconnect(env: env, obj: obj, transport: opts[:transport]) if obj
    rescue StandardError
      # Preserve the handshake/cancellation error if cleanup also fails.
      nil
    end
    raise e
  end

  # mqtt 0.7 raises reader failures asynchronously into the thread that
  # called connect, NOT the subscriber. Keep that owner alive through
  # subscription and teardown, including the primary MQTT connection.
  def mesh_mqtt_connect(opts = {})
    ready = Queue.new
    state = { commands: Queue.new, result: Queue.new, mutex: Mutex.new }
    state[:thread] = Thread.new do
      obj = nil
      reader = nil
      error = nil
      announced = false
      begin
        Thread.handle_interrupt(StandardError => :never, MQTT::Exception => :never) do
          Thread.handle_interrupt(StandardError => :immediate, MQTT::Exception => :immediate) do
            obj = mesh_mqtt_client(opts)
            obj.instance_variable_set(:@pwn_mesh_mqtt_owner, state)
            obj.connect
            reader = obj.instance_variable_get(:@read_thread)
            ready << obj
            announced = true
            job = state[:commands].pop
            Meshtastic::MQTT.subscribe(job[:options], &job[:callback])
          end
        rescue StandardError, MQTT::Exception => e
          error = e
        ensure
          # Capture before disconnect clears it; join before the
          # owner exits so no reader can raise into a dead owner.
          reader ||= obj&.instance_variable_get(:@read_thread)
          begin
            obj&.disconnect(false)
          rescue StandardError, MQTT::Exception => e
            error ||= e
          ensure
            reader&.kill
            reader&.join
          end
        end
      rescue StandardError, MQTT::Exception => e
        error ||= e
      ensure
        ready << error unless announced
        state[:result] << error
      end
    end
    result = ready.pop
    raise result if result.is_a?(Exception)

    transferred = true
    result
  rescue MQTT::Exception => e
    raise IOError, "#{e.class}: #{e.message}"
  ensure
    unless transferred
      state&.dig(:thread)&.kill
      state&.dig(:thread)&.join
    end
  end

  # Construct before connecting so even a cancelled CONNACK wait owns
  # a closeable socket. Match Meshtastic's broker defaults and ID format.
  def mesh_mqtt_client(opts = {})
    options = opts[:options]
    id = options[:client_id] || SecureRandom.hex(4)
    id = format('%08x', id) if id.is_a?(Integer)
    MQTT::Client.new(host: options[:host] || 'mqtt.meshtastic.org', port: options[:port] || 1883,
                     ssl: options[:tls], username: options[:username] || 'meshdev',
                     password: options[:password] || 'large4cats', client_id: id.to_s.delete('!'),
                     keep_alive: options[:keep_alive] || 15, ack_timeout: options[:ack_timeout] || 30)
  end

  def mesh_mqtt_subscribe(opts = {})
    obj = opts[:options][:mqtt_obj]
    state = obj.instance_variable_get(:@pwn_mesh_mqtt_owner)
    return Meshtastic::MQTT.subscribe(opts[:options], &opts[:callback]) unless state

    state[:mutex].synchronize do
      raise IOError, 'MQTT connection already subscribed; reconnect first' if state[:subscribed]

      state[:subscribed] = true
      state[:commands] << opts
    end
    error = state[:result].pop
    raise error if error

    nil
  rescue MQTT::Exception => e
    raise IOError, "#{e.class}: #{e.message}"
  end

  def mesh_mqtt_send_text(opts = {})
    Meshtastic::MQTT.send_text(opts.merge({}))
  rescue MQTT::Exception => e
    raise IOError, "#{e.class}: #{e.message}"
  end

  private :mesh_mqtt_connect, :mesh_mqtt_subscribe, :mesh_mqtt_client, :mesh_mqtt_send_text

  # Treat only explicit true-ish values as MQTT TLS (YAML "false" is a truthy string).
  def mesh_mqtt_tls?(opts = {})
    tls = opts[:tls]
    return false if tls.nil? || tls == false

    %w[true yes 1].include?(tls.to_s.strip.downcase)
  end

  # Open a Meshtastic session. auto probes serial → bluetooth → tcp → mqtt.
  def mesh_connect(opts = {})
    env = opts[:env] || {}
    selected = mesh_transport(env: env)
    kinds = selected == :auto ? PWN::Runtime::REPL::Mesh::PWN_MESH_TRANSPORTS : [selected]
    errors = []
    kinds.each do |kind|
      obj = mesh_connect_one(env: env, transport: kind)
      PWN.send(:remove_const, :MeshTransport) if PWN.const_defined?(:MeshTransport)
      PWN.const_set(:MeshTransport, kind)
      return obj
    rescue StandardError => e
      errors << "#{kind}: #{e.class}: #{e.message}"
      raise unless selected == :auto
    end
    raise IOError, "pwn-mesh: no transport connected (#{errors.join('; ')})" if errors.any?

    raise IOError, 'pwn-mesh: no Meshtastic transport connected'
  end

  # Subscribe for inbound TEXT_MESSAGE_APP frames.
  def mesh_subscribe(opts = {})
    Meshtastic::MeshInterface.prepend(PWN::Runtime::REPL::Mesh::EMPTY_DATA_DECODER) unless Meshtastic::MeshInterface.ancestors.include?(PWN::Runtime::REPL::Mesh::EMPTY_DATA_DECODER)
    env = opts[:env] || {}
    obj = opts[:obj]
    psks = opts[:psks]
    kind = opts[:transport] || mesh_bound_transport(env: env)
    on_message = opts[:on_message]
    obj.instance_variable_set(:@pwn_mesh_users, { mutex: Mutex.new, users: {} }) unless obj.nil? || obj.frozen?
    # Capture the subscriber's origin before reconnects can change the
    # live binding. Keep host metadata outside the wire packet and do
    # not mutate transport-owned history records.
    blk = proc do |msg|
      if msg.is_a?(Hash)
        mesh_remember_node_user(obj: obj, msg: msg)
        mesh_remember_sender_position(obj: obj, msg: msg)
        packet = msg[:packet].is_a?(Hash) ? msg[:packet] : msg
        short_name = mesh_node_short_name(obj: obj, id: packet[:from] || packet[:node_id_from])
        name = if kind == :mqtt
                 mesh_channel_name_from_topic(topic: msg[:topic] || packet[:topic])
               elsif packet[:decoded].is_a?(Hash)
                 mesh_channel_name_for_index(index: packet.fetch(:channel, 0), env: env, obj: obj)
               end
        msg = msg.merge(mesh_transport: kind, mesh_short_name: short_name, mesh_obj: obj, mesh_channel_name: name)
      end
      on_message.call(msg)
    rescue StandardError, MQTT::Exception => e
      mesh_ui_puts(text: "RX callback failed: #{e.class}; subscription continues.", connection: opts[:connection])
    end
    case kind
    when :serial
      Meshtastic::Serial.subscribe(serial_obj: obj, psks: psks, &blk)
    when :bluetooth
      Meshtastic::Bluetooth.subscribe(bluetooth_obj: obj, psks: psks, &blk)
    when :tcp
      Meshtastic::TCP.subscribe(tcp_obj: obj, psks: psks, &blk)
    else
      mesh_mqtt_subscribe(
        options: { mqtt_obj: obj,
                   region: mesh_mqtt_region(region: opts[:region], env: env),
                   topic: mesh_mqtt_topic(env: env, topic: opts[:topic]),
                   psks: psks },
        callback: blk
      )
    end
  end

  # Send a text frame on the active mesh transport.
  def mesh_text_payload_max(opts = {})
    return 0 unless opts.is_a?(Hash)

    cap = opts[:max] || Meshtastic::Constants::DATA_PAYLOAD_LEN
    # DATA_PAYLOAD_LEN is the protobuf Data.payload max. A MeshPacket
    # around a full-size payload is ~260 bytes and will not fit a 256-byte
    # LoRa frame, so the radio accepts ToRadio then silently drops TX.
    lora = 256
    overhead = 32
    [cap, lora - overhead].min
  end

  def mesh_payload_fits?(opts = {})
    return false unless opts.is_a?(Hash)

    text = opts[:text].to_s
    max = opts[:max] || mesh_text_payload_max
    text.length <= max && text.bytesize <= max
  end

  def mesh_tx_row_ready?(opts = {})
    mesh_tx_outcome(opts) == :ok
  end

  def mesh_tx_outcome(opts = {})
    return :idle unless opts.is_a?(Hash)

    row = opts[:row]
    return :idle unless row.is_a?(Hash)

    packet = row[:packet] || row['packet']
    return :idle unless packet.is_a?(Hash)

    decoded = packet[:decoded] || packet['decoded']
    return :idle unless decoded.is_a?(Hash)

    port = decoded[:portnum] || decoded['portnum']
    return :idle unless %w[5 ROUTING_APP].include?(port.to_s) || port == :ROUTING_APP

    want = opts[:request_id]
    got = decoded[:request_id] || decoded['request_id']
    return :idle if want && got && want.to_i != got.to_i

    routing = decoded[:payload] || decoded['payload']
    routing = Meshtastic::Routing.decode(routing).to_h if routing.is_a?(String)
    reason = routing[:error_reason] if routing.is_a?(Hash)
    reason = Meshtastic::Routing::Error.lookup(reason) || reason if reason.is_a?(Integer)
    name = reason.to_s
    return :ok if reason.nil? || %w[0 NONE].include?(name)
    return :rate_limited if name == 'RATE_LIMIT_EXCEEDED'

    :error
  end

  def mesh_wait_tx_slot(opts = {})
    return :ok unless opts.is_a?(Hash)

    obj = opts[:obj]
    return :ok unless obj.is_a?(Hash)

    timeout = opts[:timeout]
    timeout = 8 if timeout.nil?
    timeout = Float(timeout)
    return :ok if timeout <= 0

    since = opts[:since].to_i
    deadline = Time.now + timeout
    loop do
      rows = if obj[:rx_mutex]
               obj[:rx_mutex].synchronize { Array(obj[:proto_data]).dup }
             else
               Array(obj[:proto_data])
             end
      rows.drop(since).each do |row|
        outcome = mesh_tx_outcome(row: row, request_id: opts[:request_id])
        return outcome unless outcome == :idle
      end
      return :timeout if Time.now >= deadline

      sleep 0.05
    end
  end

  def mesh_text_chunks(opts = {})
    return [] unless opts.is_a?(Hash)

    text = opts[:text].to_s
    max = mesh_text_payload_max
    return [text] if mesh_payload_fits?(text: text, max: max)

    n = 2
    loop do
      prefix = "(#{n}/#{n}) "
      body_max = max - prefix.length
      raise ArgumentError, "DATA_PAYLOAD_LEN #{max} cannot hold a chunk prefix" if body_max < 1

      bodies = []
      offset = 0
      while offset < text.length
        take = body_max
        piece = text[offset, take].to_s
        while !mesh_payload_fits?(text: "#{prefix}#{piece}", max: max) && take > 1
          take -= 1
          piece = text[offset, take].to_s
        end
        bodies << piece
        offset += piece.length
        next unless offset < text.length && piece.match?(/[^[:space:]]\z/)

        cut = piece.rindex(/[[:space:]]/)
        next unless cut&.positive?

        bodies[-1] = piece[0, cut + 1]
        offset = offset - piece.length + bodies[-1].length
      end
      if bodies.size <= n
        total = bodies.size
        return bodies.each_with_index.map { |body, i| "(#{i + 1}/#{total}) #{body}" }
      end
      n = bodies.size
    end
  end

  def mesh_node_user(opts = {})
    obj = opts[:obj]
    return unless obj.is_a?(Hash)

    rows = obj[:rx_mutex] ? obj[:rx_mutex].synchronize { Array(obj[:proto_data]).dup } : Array(obj[:proto_data]).dup
    user = nil
    rows.each do |row|
      next unless row.is_a?(Hash)

      info = row[:node_info] || row[:nodeInfo]
      if info.is_a?(Hash) && mesh_same_node?(left: info[:num], right: opts[:num])
        found = info[:user]
        user = found if found.is_a?(Hash)
      end
      packet = row[:packet]
      next unless packet.is_a?(Hash) && mesh_same_node?(left: packet[:from], right: opts[:num])

      data = packet[:decoded]
      next unless data.is_a?(Hash) && %w[4 NODEINFO_APP].include?(data[:portnum].to_s)

      payload = data[:payload]
      user = payload.is_a?(String) ? Meshtastic::User.decode(payload).to_h : payload
    end
    user if user.is_a?(Hash)
  end

  def mesh_dm_key(opts = {})
    kind = opts[:kind]
    raise IOError, 'MQTT PKI DMs are unsupported; message remains unsent. Use a device transport.' if kind == :mqtt

    obj = opts[:obj]
    raise IOError, 'No connected radio; message remains unsent.' unless obj.is_a?(Hash)

    num = opts[:to].delete_prefix('!').to_i(16)
    user = mesh_node_user(obj: obj, num: num)
    return user[:public_key] if user && user[:public_key].to_s.bytesize == 32

    own = mesh_node_user(obj: obj, num: obj[:my_node_num])
    raise IOError, 'Local radio public key unavailable; reconnect to refresh NodeInfo. Message remains unsent.' unless own && own[:public_key].to_s.bytesize == 32

    timeout = Float(opts.fetch(:timeout, 15))
    raise ArgumentError, 'key timeout must be between 0 and 60 seconds' unless timeout.finite? && (0..60).cover?(timeout)

    mesh_ui_puts(text: "Discovering public key for #{opts[:to]} (up to #{timeout}s); DM text is held locally.")
    data = Meshtastic::Data.new(portnum: :NODEINFO_APP, payload: Meshtastic::User.new(own).to_proto, want_response: true)
    transport = { serial: Meshtastic::Serial, bluetooth: Meshtastic::Bluetooth, tcp: Meshtastic::TCP }.fetch(kind)
    transport.send_data({ "#{kind}_obj": obj, to: opts[:to], channel: opts[:radio] || 0,
                          data: data, port_num: Meshtastic::PortNum::NODEINFO_APP, want_ack: true })
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      user = mesh_node_user(obj: obj, num: num)
      return user[:public_key] if user && user[:public_key].to_s.bytesize == 32

      break if obj[:closing] || Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

      sleep 0.05
    end
    raise IOError, 'Destination public key discovery timed out; message remains unsent. Retry with /msg.'
  end

  def mesh_same_node?(opts = {})
    left = mesh_format_node_id(id: opts[:left])
    right = mesh_format_node_id(id: opts[:right])
    left.match?(/\A![0-9a-f]{8}\z/) && left == right
  end

  private :mesh_node_user, :mesh_dm_key, :mesh_same_node?

  # MQTT has no PhoneAPI node inventory. Retain observed User records
  # on this connection only; a reconnect cannot reuse another's names.
  def mesh_remember_node_user(opts = {})
    cache = opts[:obj].instance_variable_get(:@pwn_mesh_users)
    return unless cache

    msg = opts[:msg]
    info = msg[:node_info] || msg[:nodeInfo]
    num = info.is_a?(Hash) ? info[:num] : msg.dig(:packet, :from)
    return unless num.is_a?(Integer)

    user = mesh_node_user(obj: { proto_data: [msg] }, num: num)
    return unless user

    cache[:mutex].synchronize do
      cache[:users].delete(num)
      cache[:users][num] = user.dup
      cache[:users].shift while cache[:users].size > 1000
    end
    mesh_mark_details_dirty(id: mesh_format_node_id(id: num))
  rescue Google::Protobuf::ParseError
    nil
  end

  # Names are display-only User.short_name, never a long-name alias.
  def mesh_node_short_name(opts = {})
    id = mesh_format_node_id(id: opts[:id])
    return unless id.match?(/\A![0-9a-f]{8}\z/)

    num = id.delete_prefix('!').to_i(16)
    cache = opts[:obj].instance_variable_get(:@pwn_mesh_users)
    user = cache[:mutex].synchronize { cache[:users][num] } if cache
    user ||= mesh_node_user(obj: opts[:obj], num: num)
    return unless user

    name = (user[:short_name] || user[:shortName] || user['short_name'] || user['shortName']).to_s.dup.force_encoding(Encoding::UTF_8).scrub
    name = name.gsub(%r{\e\[[0-?]*[ -/]*[@-~]}, '').gsub(/[[:cntrl:]\p{Zl}\p{Zp}·]/, ' ').gsub(/\A[[:space:]]+|[[:space:]]+\z/, '')
    name unless name.empty?
  end

  # A nil snapshot means the name was not known at receive time. Resolve
  # it at paint from that connection and any connected radio inventory.
  # Never substitute the destination or gateway name.
  def mesh_resolve_short_name(opts = {})
    configured = mesh_configured_from_short_name(env: opts[:env], channel_name: opts[:channel_name], id: opts[:id])
    return configured if configured

    snapshot = opts[:snapshot]
    return snapshot unless snapshot.to_s.strip.empty?

    id = opts[:id]
    [opts[:obj], opts[:mesh_obj]].each do |candidate|
      name = mesh_node_short_name(obj: candidate, id: id)
      return name if name
    end
    mesh_radio_short_name(id: id)
  end

  # A width-2 short name consumes the following space in curses, so the
  # separator paints as '· ' unless the field carries the extra cell.
  def mesh_pad_wide_field(opts = {})
    text = opts[:text].to_s
    pad = text.scan(/\X/).sum { |grapheme| [Unicode::DisplayWidth.of(grapheme) - 1, 0].max }
    "#{text}#{' ' * pad}"
  end

  def mesh_radio_short_name(opts = {})
    candidates = []
    candidates << PWN::MeshObj if PWN.const_defined?(:MeshObj)
    candidates.concat(PWN::MeshReceivers.filter_map { |record| record[:obj] }) if PWN.const_defined?(:MeshReceivers)
    candidates.each do |candidate|
      name = mesh_node_short_name(obj: candidate, id: opts[:id])
      return name if name
    end
    nil
  end

  # channel.<name>.from is the local node id. Its short name is the last
  # four bytes of that value, not a node-database name.
  def mesh_configured_from_short_name(opts = {})
    env = opts[:env].is_a?(Hash) ? opts[:env] : {}
    channels = env[:channel]
    return unless channels.is_a?(Hash)

    shown = mesh_format_node_id(id: opts[:id])
    names = [opts[:channel_name], channels[:active]].filter_map { |name| name.to_s unless name.to_s.empty? }.uniq
    names.each do |name|
      slot = channels[name.to_sym] || channels[name]
      next unless slot.is_a?(Hash) && slot.key?(:from) && !slot[:from].to_s.strip.empty?

      configured = mesh_format_node_id(id: slot[:from])
      next unless configured == shown

      chosen = mesh_specific_short_name(slot: slot)
      return chosen if chosen

      tail = slot[:from].to_s.b.byteslice(-4, 4) || slot[:from].to_s.b
      tail = tail.force_encoding(Encoding::UTF_8).scrub
      return tail unless tail.empty?
    end
    nil
  end

  def mesh_specific_short_name(opts = {})
    slot = opts[:slot]
    return unless slot.is_a?(Hash)
    return unless slot.key?(:short_name) || slot.key?('short_name')

    raw = slot.key?(:short_name) ? slot[:short_name] : slot['short_name']
    return if raw.nil?

    name = raw.to_s.dup.force_encoding(Encoding::UTF_8).scrub
    name = name.gsub(%r{\e\[[0-?]*[ -/]*[@-~]}, '').gsub(/[[:cntrl:]\p{Zl}\p{Zp}·]/, ' ').gsub(/\A[[:space:]]+|[[:space:]]+\z/, '')
    name unless name.empty?
  end

  private :mesh_node_short_name, :mesh_remember_node_user, :mesh_resolve_short_name, :mesh_radio_short_name,
          :mesh_pad_wide_field, :mesh_configured_from_short_name, :mesh_specific_short_name

  def mesh_send_text(opts = {})
    env = opts[:env] || {}
    obj = opts[:obj]
    from = opts[:from]
    channel = opts[:channel]
    psks = opts[:psks]
    dest = opts[:to].to_s
    dest = '!ffffffff' if dest.empty?
    kind = opts[:transport] || mesh_bound_transport(env: env)
    channel_name = opts[:channel_name].to_s
    from_id = if kind == :mqtt
                mesh_mqtt_from(env: env, obj: obj, from: from, channel_name: channel_name)
              else
                mesh_self_node_id(env: env, obj: obj, channel_name: channel_name)
              end
    short_name = mesh_resolve_short_name(obj: obj, id: from_id, env: env, channel_name: channel_name)
    radio = opts[:radio]
    radio = mesh_radio_index_for_name(env: env, obj: obj, name: channel_name) if radio.nil? && !channel_name.empty?
    radio = mesh_radio_channel(env: env, obj: obj) if radio.nil? && %i[serial bluetooth tcp].include?(kind)
    dm_key = nil
    unless mesh_broadcast?(to: dest)
      raise ArgumentError, 'DM destination must be ! followed by eight hex digits' unless dest.match?(/\A![0-9a-fA-F]{8}\z/)

      PWN.send(:remove_const, :MeshPendingDm) if PWN.const_defined?(:MeshPendingDm)
      PWN.const_set(:MeshPendingDm, { to: dest, text: opts[:text].to_s, channel_name: channel_name })
      dm_key = mesh_dm_key(obj: obj, kind: kind, to: dest, radio: radio, timeout: opts.fetch(:key_timeout, 15))
    end
    chunks = mesh_text_chunks(text: opts[:text])
    chunks.each_with_index do |piece, _idx|
      echoed = false
      attempts = 0
      loop do
        raise IOError, 'Origin connection closed; remaining reply text is unsent.' if opts[:connection] && (!opts[:connection][:active] || opts[:connection][:stopped])

        attempts += 1
        packet_id = Random.rand(2...0xffffffff)
        since = obj.is_a?(Hash) ? Array(obj[:proto_data]).size : 0
        if dm_key
          bytes = Meshtastic::MeshInterface.new.send_text(from: obj[:my_node_num] || 0, to: dest, channel: radio || 0, text: piece, want_ack: true, psks: nil, last_packet_id: packet_id - 1)
          packet = Meshtastic::ToRadio.decode(bytes)
          packet.packet.pki_encrypted = true
          packet.packet.public_key = dm_key
          transport = { serial: Meshtastic::Serial, bluetooth: Meshtastic::Bluetooth, tcp: Meshtastic::TCP }.fetch(kind)
          transport.send_to_radio({ "#{kind}_obj": obj, to_radio: packet.to_proto })
        else
          case kind
          when :serial
            tx = { serial_obj: obj, to: dest, text: piece, want_ack: true, last_packet_id: packet_id - 1 }
            tx[:channel] = radio unless radio.nil?
            Meshtastic::Serial.send_text(tx)
          when :bluetooth
            tx = { bluetooth_obj: obj, to: dest, text: piece, want_ack: true, last_packet_id: packet_id - 1 }
            tx[:channel] = radio unless radio.nil?
            Meshtastic::Bluetooth.send_text(tx)
          when :tcp
            tx = { tcp_obj: obj, to: dest, text: piece, want_ack: true, last_packet_id: packet_id - 1 }
            tx[:channel] = radio unless radio.nil?
            Meshtastic::TCP.send_text(tx)
          else
            send_psks = psks
            send_psks = mesh_channel_psks(env: env) if send_psks.nil? || send_psks.empty?
            mesh_mqtt_send_text(
              mqtt_obj: obj,
              last_packet_id: packet_id - 1,
              from: from_id,
              to: dest,
              region: mesh_mqtt_region(region: opts[:region], env: env),
              topic: mesh_mqtt_topic(env: env, topic: opts[:topic]),
              channel_id: channel_name,
              text: piece,
              psks: send_psks
            )
          end
        end
        unless echoed
          last_tx = { id: packet_id, from: from_id, to: dest, text: piece.to_s, at: Time.now }
          obj.instance_variable_set(:@pwn_mesh_last_tx, last_tx) unless obj.nil? || obj.frozen?
          if !PWN.const_defined?(:MeshObj) || obj.equal?(PWN::MeshObj)
            PWN.send(:remove_const, :MeshLastTx) if PWN.const_defined?(:MeshLastTx)
            PWN.const_set(:MeshLastTx, last_tx)
          end
          mesh_handle_rx(
            local: true,
            env: env,
            obj: obj,
            transport: kind,
            channel_name: channel_name,
            msg: {
              mesh_short_name: short_name,
              packet: {
                id: packet_id,
                channel: radio,
                pki_encrypted: !dm_key.nil?,
                node_id_from: from_id,
                node_id_to: dest,
                decoded: { portnum: :TEXT_MESSAGE_APP, payload: piece.to_s }
              }
            }
          )
          echoed = true
        end
        break unless %i[serial bluetooth tcp].include?(kind)

        slot = mesh_wait_tx_slot(obj: obj, since: since, request_id: packet_id)
        break if slot == :ok || slot == :timeout || slot == :error || attempts >= 8
      end
    end
    return unless dm_key && PWN.const_defined?(:MeshPendingDm)

    PWN.send(:remove_const, :MeshPendingDm)
    PWN.const_set(:MeshPendingDm, nil)
  end

  # Close the Meshtastic session opened by #mesh_connect.
  def mesh_disconnect(opts = {})
    env = opts[:env] || {}
    obj = opts[:obj]
    return if obj.nil?

    case opts[:transport] || mesh_bound_transport(env: env)
    when :serial
      Meshtastic::Serial.disconnect(serial_obj: obj)
    when :bluetooth
      Meshtastic::Bluetooth.disconnect(bluetooth_obj: obj)
    when :tcp
      Meshtastic::TCP.disconnect(tcp_obj: obj)
    else
      state = obj.instance_variable_get(:@pwn_mesh_mqtt_owner)
      if state
        state[:thread].kill
        state[:thread].join
      else
        Meshtastic::MQTT.disconnect(mqtt_obj: obj)
      end
    end
  end

  # Send compose text on the active channel, or a @!nodeid DM.
  def mesh_compose_send(opts = {})
    env = opts[:env] || mesh_env_hash
    obj = opts[:obj]
    tx_text = opts[:text].to_s.dup
    to = '!ffffffff'
    if tx_text.include?('@!')
      to_raw = tx_text.split('@').last.chomp[0..8]
      to = to_raw if to_raw[1..].match?(/^[a-fA-F0-9]{8}$/)
      tx_text.gsub!("@#{to_raw}", '').strip!
    end
    channel_name = (env[:channel] || {})[:active].to_s
    raise ArgumentError, 'use /msg <channel|!nodeid> <text> or /channel <name>' if to == '!ffffffff' && channel_name.empty?

    slot = (env[:channel] || {})[channel_name.to_sym] || {}
    mesh_send_text(
      env: env,
      obj: obj,
      from: mesh_self_node_id(env: env, obj: obj),
      to: to,
      region: slot[:region],
      topic: slot[:topic],
      channel: slot[:channel_num] || channel_name,
      channel_name: channel_name,
      radio: mesh_radio_index_for_name(env: env, obj: obj, name: channel_name),
      text: tx_text,
      psks: mesh_channel_psks(env: env)
    )
  end

  # Named Meshtastic channel keys from plugins.meshtastic.channel (not :active).
  def mesh_channel_names(opts = {})
    env = opts[:env] || mesh_env_hash
    ch = env[:channel] || {}
    ch.keys.map(&:to_s).reject { |k| k == 'active' }
  end

  def mesh_env_hash(opts = {})
    return {} unless opts.is_a?(Hash)

    env = opts[:env]
    return env if env.is_a?(Hash)
    return {} unless defined?(PWN::Config::Env) && PWN::Config::Env.is_a?(Hash)

    PWN::Config::Env.dig(:runtime, :repl, :mesh) || {}
  end

  def mesh_submit(opts = {})
    request = opts[:request].to_s.dup
    return if request.empty?

    request = '/back' if request == 'back'
    if request.start_with?('/') && !PWN_MESH_SLASH_COMMANDS.include?(request.split.first) && request != '/'
      mesh_ui_puts(text: 'Unknown command. Use /help or /menu.')
      return
    end
    Pry.config.hooks.get_hook(:after_read, :pwn_mesh_hook).call(request, opts[:pry])
  rescue StandardError => e
    mesh_ui_puts(text: "Command failed: #{e.class}: #{e.message}")
  end

  # Workers enqueue RX; curses alone owns terminal input and drawing.
  def mesh_console_loop(opts = {})
    pi = opts[:pry]
    live_input = opts[:getch].nil?
    reader = opts[:getch]
    unless reader
      PWN::MeshTxWin.keypad(true)
      PWN::MeshTxWin.timeout = 100
      reader = proc { PWN::MeshTxWin.getch }
    end
    text = +''
    cursor = 0
    history = []
    history_index = 0
    draft = +''
    draft_cursor = 0
    while pi.config.pwn_mesh
      mesh_apply_resize(getch: opts[:getch]) if live_input
      mesh_drain_events
      mesh_flush_details
      mesh_draw_input(text: text, cursor: cursor)
      mesh_sync_screen if live_input
      key = reader.call
      case key
      when Curses::KEY_RESIZE
        mesh_apply_resize(getch: opts[:getch], force: true)
        mesh_draw_input(text: text, cursor: cursor)
        mesh_sync_screen
        next
      when "\u0004", 4
        break if text.empty?
      when "\u0014", 20
        mesh_toggle_focus
      when "\n", "\r", 10, 13, Curses::KEY_ENTER
        if mesh_browsing?
          mesh_set_focus(focus: :compose)
          next
        end
        submitted = text.dup
        unless submitted.strip.empty? || history.last == submitted
          history << submitted.dup
          history.shift if history.length > 100
        end
        history_index = history.length
        draft = +''
        draft_cursor = 0
        text.clear
        cursor = 0
        mesh_draw_input(text: text, cursor: cursor)
        mesh_submit(request: submitted, pry: pi)
      when Curses::KEY_UP
        if mesh_info_focus?
          mesh_scroll_side(key: :up)
          next
        end
        if mesh_browsing?
          mesh_scroll_conversation(key: :up)
          next
        end
        next if history.empty? || history_index.zero?

        if history_index == history.length
          draft = text.dup
          draft_cursor = cursor
        end
        history_index -= 1
        text = history[history_index].dup
        cursor = text.length
      when Curses::KEY_DOWN
        if mesh_info_focus?
          mesh_scroll_side(key: :down)
          next
        end
        if mesh_browsing?
          mesh_scroll_conversation(key: :down)
          next
        end
        next if history_index >= history.length

        history_index += 1
        text = history_index == history.length ? draft.dup : history[history_index].dup
        cursor = history_index == history.length ? draft_cursor : text.length
      when Curses::KEY_PPAGE
        if mesh_info_focus?
          mesh_scroll_side(key: :page_up)
        elsif mesh_browsing?
          mesh_scroll_conversation(key: :page_up)
        end
      when Curses::KEY_NPAGE
        if mesh_info_focus?
          mesh_scroll_side(key: :page_down)
        elsif mesh_browsing?
          mesh_scroll_conversation(key: :page_down)
        end
      when "\u007f", "\b", 127, 8, Curses::KEY_BACKSPACE
        next if mesh_browsing?

        if cursor.positive?
          cursor -= 1
          text.slice!(cursor)
        end
      when Curses::KEY_DC
        text.slice!(cursor) unless mesh_browsing?
      when Curses::KEY_LEFT
        cursor = [cursor - 1, 0].max unless mesh_browsing?
      when Curses::KEY_RIGHT
        cursor = [cursor + 1, text.length].min unless mesh_browsing?
      when Curses::KEY_HOME, "\u0001"
        if mesh_info_focus?
          mesh_scroll_side(key: :home)
        elsif mesh_browsing?
          mesh_scroll_conversation(key: :home)
        else
          cursor = 0
        end
      when Curses::KEY_END, "\u0005"
        if mesh_info_focus?
          mesh_scroll_side(key: :end)
        elsif mesh_browsing?
          mesh_scroll_conversation(key: :end)
        else
          cursor = text.length
        end
      when "\u0015"
        unless mesh_browsing?
          text.clear
          cursor = 0
        end
      when "\t", 9
        next if mesh_browsing?

        hits = pwn_mesh_menu_rows(line: text)
        choice = mesh_menu_pick(title: 'Commands', items: hits) unless hits.empty?
        if choice
          text = text.include?(' ') ? "#{text.split.first} #{choice}" : choice.dup
          cursor = text.length
        end
      when Curses::KEY_MOUSE
        mesh_open_gps_click
      when 'g', 'G'
        if mesh_browsing?
          mesh_open_displayed_gps
          next
        end
        text.insert(cursor, key)
        cursor += key.length
      else
        mesh_set_focus(focus: :compose) if mesh_browsing? && key.is_a?(String) && key.ord >= 32
        if key.is_a?(String) && key.ord >= 32
          text.insert(cursor, key)
          cursor += key.length
        end
      end
    end
  rescue Interrupt
    nil
  end

  def mesh_drain_events
    return unless PWN.const_defined?(:MeshEvents)

    loop do
      event = PWN::MeshEvents.pop(true)
      if event[:connection]
        next unless event[:connection][:active]
      elsif event[:obj] && (!PWN.const_defined?(:MeshObj) || !event[:obj].equal?(PWN::MeshObj))
        next
      end

      if event[:notice]
        notice = mesh_notice_text(text: event[:notice])
        mesh_notice(text: notice) if notice
      elsif event[:msg]
        mesh_handle_rx(**{ msg: event[:msg], obj: event[:obj], connection: event[:connection], env: event[:connection]&.dig(:env) }.compact)
      else
        mesh_ui_puts(text: event[:text], connection: event[:connection], immediate: true)
      end
    end
  rescue ThreadError
    nil
  end

  def mesh_draw_input(opts = {})
    win = PWN::MeshTxWin
    text = opts[:text].to_s
    cursor = opts[:cursor].to_i
    width = [win.maxx - 6, 1].max
    offset = [cursor - width + 1, 0].max
    win.erase
    mesh_box!(win: win)
    compose = mesh_focus == :compose
    win.attron(mesh_pair(:compose) | Curses::A_BOLD | (compose ? Curses::A_REVERSE : 0)) do
      win.setpos(0, 2)
      win.addstr(compose ? ' COMPOSE · active ' : ' COMPOSE ')
      win.setpos(1, 2)
      win.addstr('› ')
    end
    win.setpos(1, 4)
    win.addstr(text[offset, width].to_s)
    win.setpos(1, 4 + cursor - offset)
    win.attron(Curses::A_REVERSE) { win.addstr(text[cursor] || ' ') }
    hits = pwn_mesh_menu_rows(line: text)
    unless hits.empty?
      win.setpos(2, 2)
      win.attron(mesh_pair(:status)) do
        win.addstr(hits.join('  ')[0, win.maxx - 4].to_s)
      end
    end
    hint = mesh_focus_hint
    win.setpos(3, 2)
    win.attron(mesh_pair(:footer)) { win.addstr(hint[0, win.maxx - 4].to_s) }
    win.refresh
  end

  def mesh_info_focus?
    %i[sndr rcvr].include?(mesh_focus)
  end

  def mesh_browsing?
    %i[conversation sndr rcvr].include?(mesh_focus)
  end

  def mesh_side_panes?
    PWN.const_defined?(:MeshSndrWin) && PWN.const_defined?(:MeshRcvrWin)
  end

  def mesh_focus_order
    order = %i[compose conversation]
    order += %i[sndr rcvr] if mesh_side_panes?
    order
  end

  def mesh_focus_hint
    case mesh_focus
    when :compose
      'Enter send   Up/Down history   Tab complete   /menu   Ctrl+T conversation   Ctrl+D back'
    when :conversation
      "↑↓ messages · HOME · PGUP · PGDN · END · g map · Ctrl+T #{mesh_side_panes? ? 'sender' : 'compose'}"
    when :sndr
      '↑↓ scroll · HOME · PGUP · PGDN · END · g map · Ctrl+T receiver'
    else
      '↑↓ scroll · HOME · PGUP · PGDN · END · g map · Ctrl+T compose'
    end
  end

  def mesh_focus
    state = PWN.const_defined?(:MeshRxState) ? PWN::MeshRxState : nil
    focus = state.is_a?(Hash) ? state[:focus] : nil
    mesh_focus_order.include?(focus) ? focus : :compose
  end

  def mesh_set_focus(opts = {})
    state = PWN.const_defined?(:MeshRxState) ? PWN::MeshRxState : {}
    PWN.const_set(:MeshRxState, state) unless PWN.const_defined?(:MeshRxState)
    focus = opts[:focus]
    focus = :compose unless mesh_focus_order.include?(focus)
    state[:focus] = focus
    mesh_paint_focus_titles
    mesh_repaint_conversation if PWN.const_defined?(:MeshRxBodyWin)
    mesh_paint_details
  end

  def mesh_toggle_focus
    order = mesh_focus_order
    index = order.index(mesh_focus) || 0
    mesh_set_focus(focus: order[(index + 1) % order.length])
  end

  def mesh_mark_pane_titles
    return unless PWN.const_defined?(:MeshRxFrameWin)

    frame = PWN::MeshRxFrameWin
    return unless frame.respond_to?(:setpos) && frame.respond_to?(:addstr)

    active = mesh_focus == :conversation
    title = active ? ' CONVERSATION · active ' : ' CONVERSATION '
    frame.setpos(0, 2)
    frame.attron(mesh_pair(:title) | Curses::A_BOLD | (active ? Curses::A_REVERSE : 0)) if frame.respond_to?(:attron)
    frame.addstr(title)
    frame.attroff(mesh_pair(:title) | Curses::A_BOLD | Curses::A_REVERSE) if frame.respond_to?(:attroff)
    frame.refresh if frame.respond_to?(:refresh)
    mesh_mark_side_title(win: PWN::MeshSndrWin, name: 'SENDER', focus: :sndr) if PWN.const_defined?(:MeshSndrWin)
    mesh_mark_side_title(win: PWN::MeshRcvrWin, name: 'RECEIVER', focus: :rcvr) if PWN.const_defined?(:MeshRcvrWin)
  end

  def mesh_mark_side_title(opts = {})
    win = opts[:win]
    return unless win.respond_to?(:setpos) && win.respond_to?(:addstr)

    active = mesh_focus == opts[:focus]
    title = active ? " #{opts[:name]} · active " : " #{opts[:name]} "
    attr = mesh_pair(:title) | Curses::A_BOLD | (active ? Curses::A_REVERSE : 0)
    win.setpos(0, 2)
    win.attron(attr) if win.respond_to?(:attron)
    win.addstr(title[0, [win.maxx - 4, 1].max]) if win.respond_to?(:maxx)
    win.addstr(title) unless win.respond_to?(:maxx)
    win.attroff(mesh_pair(:title) | Curses::A_BOLD | Curses::A_REVERSE) if win.respond_to?(:attroff)
    win.refresh if win.respond_to?(:refresh)
  end

  def mesh_paint_focus_titles
    mesh_mark_pane_titles
    return unless PWN.const_defined?(:MeshTxWin)

    win = PWN::MeshTxWin
    return unless win.respond_to?(:setpos) && win.respond_to?(:addstr) && win.respond_to?(:maxx)

    compose = mesh_focus == :compose
    width = [win.maxx - 4, 1].max
    win.setpos(0, 2)
    win.attron(mesh_pair(:compose) | Curses::A_BOLD | (compose ? Curses::A_REVERSE : 0)) if win.respond_to?(:attron)
    win.addstr((compose ? ' COMPOSE · active ' : ' COMPOSE ').ljust(width)[0, width])
    win.attroff(mesh_pair(:compose) | Curses::A_BOLD | Curses::A_REVERSE) if win.respond_to?(:attroff)
    hint = mesh_focus_hint
    win.setpos(3, 2)
    win.addstr(hint.ljust(width)[0, width])
    win.refresh if win.respond_to?(:refresh)
  end

  def mesh_note_rx_line(opts = {})
    state = PWN.const_defined?(:MeshRxState) ? PWN::MeshRxState : {}
    PWN.const_set(:MeshRxState, state) unless PWN.const_defined?(:MeshRxState)
    state[:lines] ||= []
    state[:lines] << { text: opts[:text].to_s.sub(/\n\z/, ''), color: opts[:color], bold: opts[:bold] == true, message: opts[:message] }
    state[:lines].shift while state[:lines].size > 4000
    state
  end

  def mesh_rx_scrolled?
    state = PWN.const_defined?(:MeshRxState) ? PWN::MeshRxState : nil
    state.is_a?(Hash) && !state[:scroll].nil?
  end

  def mesh_conversation_page
    win = PWN.const_defined?(:MeshRxBodyWin) ? PWN::MeshRxBodyWin : nil
    height = win.respond_to?(:maxy) ? win.maxy.to_i : 1
    [height, 1].max
  end

  # Live view stores nil, not row 0. nil.to_i would jump to the top.
  # When messages exist, the keys select a message. Line scroll is only
  # the fallback for a transcript that has no message records.
  def mesh_scroll_conversation(opts = {})
    state = PWN.const_defined?(:MeshRxState) ? PWN::MeshRxState : {}
    PWN.const_set(:MeshRxState, state) unless PWN.const_defined?(:MeshRxState)
    state[:lines] ||= []
    unless mesh_select_conversation?(key: opts[:key])
      page = mesh_conversation_page
      bottom = [state[:lines].length - page, 0].max
      case opts[:key]
      when :up
        state[:scroll] = [(state[:scroll] || bottom) - 1, 0].max
      when :down
        unless state[:scroll].nil?
          state[:scroll] += 1
          state[:scroll] = nil if state[:scroll] >= bottom
        end
      when :page_up
        state[:scroll] = [(state[:scroll] || bottom) - page, 0].max
      when :page_down
        if state[:scroll].nil? || state[:scroll] >= bottom
          state[:scroll] = nil
        else
          state[:scroll] = [state[:scroll] + page, bottom].min
          state[:scroll] = nil if state[:scroll] >= bottom
        end
      when :home
        state[:scroll] = bottom.zero? ? nil : 0
      when :end
        state[:scroll] = nil
      end
    end
    mesh_repaint_conversation
    mesh_paint_details
  end

  def mesh_select_conversation?(opts = {})
    state = PWN.const_defined?(:MeshRxState) ? PWN::MeshRxState : nil
    return false unless state.is_a?(Hash)

    indexes = Array(state[:detail_rows]).map { |row| row[:index] }
    return false if indexes.empty?

    current = state[:selected]
    current = indexes.last unless indexes.include?(current)
    pos = indexes.index(current)
    step = (mesh_conversation_page / 3).clamp(1, indexes.length)
    case opts[:key]
    when :up
      state[:selected] = indexes[[pos - 1, 0].max]
    when :down
      pos += 1
      state[:selected] = pos >= indexes.length - 1 ? nil : indexes[pos]
    when :page_up
      state[:selected] = indexes[[pos - step, 0].max]
    when :page_down
      pos = [pos + step, indexes.length - 1].min
      state[:selected] = pos >= indexes.length - 1 ? nil : indexes[pos]
    when :home
      state[:selected] = indexes.first
    when :end
      state[:selected] = nil
    end
    mesh_reveal_selected
    true
  end

  def mesh_reveal_selected
    state = PWN::MeshRxState
    if state[:selected].nil?
      state[:scroll] = nil
      return
    end

    at = Array(state[:lines]).index { |line| line[:message] == state[:selected] }
    return if at.nil?

    bottom = [state[:lines].length - mesh_conversation_page, 0].max
    state[:scroll] = at >= bottom ? nil : at
  end

  def mesh_repaint_conversation
    return unless PWN.const_defined?(:MeshRxBodyWin) && PWN.const_defined?(:MeshMutex)
    return unless PWN.const_defined?(:MeshRxState)

    win = PWN::MeshRxBodyWin
    return unless win.respond_to?(:clear) && win.respond_to?(:addstr)

    state = PWN::MeshRxState
    lines = Array(state[:lines])
    page = mesh_conversation_page
    bottom = [lines.length - page, 0].max
    start = state[:scroll].nil? ? bottom : state[:scroll].to_i.clamp(0, bottom)
    selected = mesh_focus == :conversation ? mesh_highlighted_message : nil
    PWN::MeshMutex.synchronize do
      win.scrollok(false) if win.respond_to?(:scrollok)
      win.clear
      win.setpos(0, 0) if win.respond_to?(:setpos)
      lines[start, page].to_a.each do |line|
        reverse = selected && line[:message] == selected[:index]
        attr = (line[:bold] ? Curses::A_BOLD : 0) | (reverse ? Curses::A_REVERSE : 0)
        win.attron(Curses.color_pair(line[:color]) | attr) if line[:color] && win.respond_to?(:attron)
        win.addstr("#{line[:text]}\n")
        win.attroff(Curses.color_pair(line[:color]) | attr) if line[:color] && win.respond_to?(:attroff)
      end
      win.refresh if win.respond_to?(:refresh)
      win.scrollok(true) if win.respond_to?(:scrollok)
    end
  end

  # Print slash-menu text into the RX pane when curses is up, else STDOUT.
  def mesh_wrap_text(opts = {})
    width = [opts[:width].to_i, 1].max
    opts[:text].to_s.split("\n", -1).flat_map do |line|
      rows = [+'']
      cells = 0
      line.each_char do |char|
        size = Unicode::DisplayWidth.of(char)
        if cells + size > width && !rows.last.empty?
          rows << +''
          cells = 0
        end
        rows.last << char
        cells += size
      end
      rows
    end
  end

  def mesh_ui_puts(opts = {})
    text = opts[:text].to_s
    return text if opts[:connection] && !opts[:connection][:active]

    if PWN.const_defined?(:MeshEvents) && text.match?(/warning|error|failed|disconnect|persist skipped|unknown command/i)
      if opts[:immediate]
        notice = mesh_notice_text(text: text)
        mesh_notice(text: notice) if notice
      else
        PWN::MeshEvents << { notice: text[0, 1024], connection: opts[:connection] }.compact
      end
      return text
    end
    if PWN.const_defined?(:MeshRxBodyWin) && PWN.const_defined?(:MeshMutex)
      win = PWN.const_get(:MeshRxBodyWin)
      mutex = PWN.const_get(:MeshMutex)
      mutex.synchronize do
        width = [win.maxx - 1, 1].max
        win.attron(mesh_pair(:notice) | Curses::A_BOLD)
        mesh_note_rx_line(text: '  SYSTEM', color: PWN::Runtime::REPL::Mesh.tone(role: :notice), bold: true)
        win.addstr("  SYSTEM\n") unless mesh_rx_scrolled?
        win.attroff(mesh_pair(:notice) | Curses::A_BOLD)
        mesh_wrap_text(text: text, width: width - 2).each do |line|
          mesh_note_rx_line(text: "  #{line}", color: PWN::Runtime::REPL::Mesh.tone(role: :notice), bold: false)
          win.addstr("  #{line}\n") unless mesh_rx_scrolled?
        end
        mesh_note_rx_line(text: '', color: PWN::Runtime::REPL::Mesh.tone(role: :notice), bold: false)
        win.addstr("\n") unless mesh_rx_scrolled?
        win.refresh
      end
    else
      puts text
    end
    text
  end

  def mesh_notice_text(opts = {})
    text = opts[:text].to_s.dup.force_encoding(Encoding::UTF_8).scrub
    text.gsub!(/\e\[[0-9;?]*[A-Za-z]/, '')
    text.gsub!(/[\x00-\x08\x0b\x0c\x0e-\x1f]/, '')
    # Serial.subscribe prints this on startup. It is not a diagnostic,
    # and capturing it opens a NOTICE before the TUI can be used.
    text.gsub!('Subscribing to serial FromRadio stream...', '')
    # Ruby prints this to stderr when a worker dies. The TUI captures stderr
    # and would open a NOTICE that hides the real failure.
    text.gsub!(/^#<Thread:0x[0-9a-f]+ .+> terminated with exception \(report_on_exception is true\):\s*/m, '')
    text.strip!
    text.empty? ? nil : text
  end

  def mesh_capture_output(opts = {})
    original_out = $stdout
    original_err = $stderr
    input, output = IO.pipe
    output.sync = true
    events = PWN::MeshEvents
    collector = Thread.new do
      loop do
        text = input.readpartial(4096)
        begin
          text << input.readpartial(4096) while text.bytesize < 16_384 && input.wait_readable(0.02)
        rescue EOFError
          # Flush the last diagnostic even when the TUI is closing.
        end
        notice = mesh_notice_text(text: text)
        events << { notice: notice } if notice
      end
    rescue IOError
      nil
    end
    $stdout = output
    $stderr = output
    opts[:run].call
  ensure
    $stdout = original_out
    $stderr = original_err
    output&.close
    collector&.join(1)
    collector&.kill
    input&.close
  end

  def mesh_notice(opts = {})
    width = [Curses.cols - 2, 80].min
    lines = mesh_wrap_text(text: opts[:text].to_s, width: [width - 4, 1].max)
    height = [lines.size + 5, Curses.lines - 2].min
    win = Curses::Window.new(height, width, (Curses.lines - height) / 2, (Curses.cols - width) / 2)
    win.keypad(true)
    offset = 0
    loop do
      win.erase
      mesh_box!(win: win)
      win.setpos(0, 2)
      win.attron(mesh_pair(:notice) | Curses::A_BOLD)
      win.addstr(' NOTICE ')
      win.attroff(mesh_pair(:notice) | Curses::A_BOLD)
      lines.drop(offset).first([height - 4, 1].max).each_with_index do |line, index|
        win.setpos(index + 1, 2)
        win.addstr(line)
      end
      win.setpos(height - 2, (width - 2) / 2)
      win.attron(mesh_pair(:notice) | Curses::A_BOLD | Curses::A_REVERSE)
      win.addstr('Ok')
      win.attroff(mesh_pair(:notice) | Curses::A_BOLD | Curses::A_REVERSE)
      win.refresh
      key = opts[:getch] ? opts[:getch].call : win.getch
      break if [10, 13, "\n", "\r", Curses::KEY_ENTER].include?(key)

      offset = [offset - 1, 0].max if key == Curses::KEY_UP
      offset += 1 if key == Curses::KEY_DOWN && offset < lines.size - (height - 4)
    end
  ensure
    win&.close
    %i[MeshRxHeaderWin MeshRxFrameWin MeshRxBodyWin MeshSndrWin MeshRcvrWin MeshTxWin].each do |name|
      next unless PWN.const_defined?(name)

      pane = PWN.const_get(name)
      pane.touch
      pane.refresh
    end
  end

  private :mesh_capture_output, :mesh_notice, :mesh_notice_text

  # Drop the submitted TX buffer so the next prompt is empty (Reline keeps the old line).
  def mesh_reset_input!(opts = {})
    return opts if PWN.const_defined?(:MeshEvents)

    pry = opts[:pry]
    input = pry.respond_to?(:input) ? pry.input : nil
    submitted = opts[:submitted].to_s
    submitted = Reline.line_buffer.to_s if submitted.empty? && defined?(Reline) && Reline.respond_to?(:line_buffer)
    submitted = input.line_buffer.to_s if submitted.empty? && input.respond_to?(:line_buffer)
    PWN.send(:remove_const, :MeshLastSubmit) if PWN.const_defined?(:MeshLastSubmit)
    PWN.const_set(:MeshLastSubmit, submitted)
    PWN.send(:remove_const, :MeshTxBlank) if PWN.const_defined?(:MeshTxBlank)
    PWN.const_set(:MeshTxBlank, true)
    if defined?(Reline)
      begin
        Reline.delete_text if Reline.respond_to?(:delete_text)
        Reline.point = 0 if Reline.respond_to?(:point=)
      rescue StandardError
        nil
      end
    end
    input.instance_variable_set(:@line_buffer, '') if input.respond_to?(:instance_variable_defined?) && input.instance_variable_defined?(:@line_buffer)
    if PWN.const_defined?(:MeshTxEpoch)
      epoch = PWN.const_get(:MeshTxEpoch).to_i
      PWN.send(:remove_const, :MeshTxEpoch)
      PWN.const_set(:MeshTxEpoch, epoch + 1)
    end
    opts
  end

  # Curses (or injected getch) picker for pwn-mesh lists. Esc/q cancels.
  def mesh_menu_pick(opts = {})
    items = Array(opts[:items]).map(&:to_s)
    title = opts[:title].to_s
    return nil if items.empty?

    current = opts[:current].to_s
    idx = items.index(current) || 0
    reader = opts[:getch]
    live = reader.nil? && PWN.const_defined?(:MeshTxWin)
    unless live || reader
      marked = items.map { |item| item == current ? "  * #{item}" : "    #{item}" }
      mesh_ui_puts(text: ([title.empty? ? 'pwn-mesh' : title] + marked).join("\n"))
      return nil
    end

    win = nil
    if live
      PWN.send(:remove_const, :MeshMenuLock) if PWN.const_defined?(:MeshMenuLock)
      PWN.const_set(:MeshMenuLock, true)
      max_h = [Curses.lines - 2, 6].max
      h = (items.length + 6).clamp(6, max_h)
      max_w = [Curses.cols - 2, 24].max
      label_w = [items.map(&:length).max.to_i + 8, title.length + 8, 44].max
      w = [label_w, max_w].min
      top = [(Curses.lines - h) / 2, 0].max
      left = [(Curses.cols - w) / 2, 0].max
      win = Curses::Window.new(h, w, top, left)
      win.keypad(true)
    end

    up = defined?(Curses::KEY_UP) ? Curses::KEY_UP : 259
    down = defined?(Curses::KEY_DOWN) ? Curses::KEY_DOWN : 258
    loop do
      if win
        mutex = PWN.const_defined?(:MeshMutex) ? PWN.const_get(:MeshMutex) : Mutex.new
        mutex.synchronize do
          win.clear
          mesh_box!(win: win)
          inner = [win.maxx - 2, 1].max
          win.attron(mesh_pair(:title) | Curses::A_BOLD)
          win.setpos(1, 2)
          win.addstr(title.upcase[0, inner - 2])
          win.attroff(mesh_pair(:title) | Curses::A_BOLD)
          visible = [win.maxy - 5, 1].max
          first = [idx - visible + 1, 0].max
          items.each_with_index.drop(first).first(visible).each do |item, i|
            row = i - first + 3

            win.setpos(row, 1)
            mark = i == idx ? '▸' : ' '
            line = "#{mark} #{item}"
            if i == idx
              win.attron(mesh_pair(:selection) | Curses::A_BOLD | Curses::A_REVERSE)
              win.addstr(line[0, inner].to_s.ljust(inner))
              win.attroff(mesh_pair(:selection) | Curses::A_BOLD | Curses::A_REVERSE)
            else
              win.addstr(line[0, inner].to_s.ljust(inner))
            end
          end
          win.setpos(win.maxy - 2, 2)
          win.attron(mesh_pair(:footer)) { win.addstr('↑↓ select   Enter apply   Esc close'[0, inner - 2]) }
          win.refresh
        end
      end

      ch = reader ? reader.call : win.getch
      return nil if ch.nil?

      case ch
      when up, 'k', 'K'
        idx = (idx - 1) % items.length
      when down, 'j', 'J'
        idx = (idx + 1) % items.length
      when 10, 13, "\n", "\r"
        return items[idx]
      when 27, "\e", 'q', 'Q'
        return nil
      else
        enter = defined?(Curses::KEY_ENTER) ? Curses::KEY_ENTER : -1
        return items[idx] if ch == enter
      end
    end
  ensure
    win&.close
    PWN.send(:remove_const, :MeshMenuLock) if PWN.const_defined?(:MeshMenuLock)
    if live
      %i[MeshRxHeaderWin MeshRxFrameWin MeshRxBodyWin MeshSndrWin MeshRcvrWin MeshTxWin].each do |name|
        next unless PWN.const_defined?(name)

        pane = PWN.const_get(name)
        pane.touch
        pane.refresh
      end
    end
    if PWN.const_defined?(:MeshTxEpoch)
      epoch = PWN.const_get(:MeshTxEpoch).to_i
      PWN.send(:remove_const, :MeshTxEpoch)
      PWN.const_set(:MeshTxEpoch, epoch + 1)
    end
  end

  def mesh_menu_root(opts = {})
    pi = opts[:pry]
    choice = mesh_menu_pick(
      title: 'pwn-mesh',
      items: %w[channel transport device status toggle-dispatch-to-pwn-ai help back],
      current: 'channel'
    )
    return nil if choice.nil?

    pwn_mesh_dispatch_slash!(request: "/#{choice}", pry: pi)
  end

  # Discover radios for the active transport (serial globs, BLE scan, tcp/mqtt config).
  def mesh_list_devices(opts = {})
    env = opts[:env] || mesh_env_hash
    case mesh_bound_transport(env: env)
    when :serial
      Dir.glob(
        %w[/dev/ttyUSB* /dev/ttyACM* /dev/cu.usbserial* /dev/cu.usbmodem* /dev/serial/by-id/*]
      ).uniq.sort
    when :bluetooth
      begin
        require 'meshtastic' unless defined?(Meshtastic) && Meshtastic.const_defined?(:Bluetooth)
        Array(Meshtastic::Bluetooth.scan(timeout: opts[:timeout] || 3)).map do |row|
          if row.is_a?(Hash)
            addr = row[:address] || row['address']
            name = row[:name] || row['name']
            paired = row[:paired] || row['paired']
            [addr, name, paired ? 'paired' : nil].compact.join(' ')
          else
            row.to_s
          end
        end
      rescue StandardError => e
        ["(bluetooth scan failed: #{e.class}: #{e.message})"]
      end
    when :tcp
      tcp = env[:tcp] || {}
      ["#{tcp[:host]}:#{tcp[:port]}"]
    else
      mqtt = env[:mqtt] || {}
      ["#{mqtt[:host]}:#{mqtt[:port]}"]
    end
  end

  # Subscribe thread for TEXT_MESSAGE_APP frames (also used after /channel|/transport|/device).
  def mesh_start_rx!(opts = {})
    mesh_stop_receivers!
    env = opts[:env] || mesh_env_hash
    primary = mesh_start_receiver!(opts.merge(env: env, transport: mesh_bound_transport(env: env)))
    PWN.send(:remove_const, :MeshSubThread) if PWN.const_defined?(:MeshSubThread)
    PWN.const_set(:MeshSubThread, primary[:thread])
    mqtt = env[:mqtt]
    return primary[:thread] unless primary[:transport] != :mqtt && mqtt.is_a?(Hash) && !mqtt.empty?

    begin
      mesh_start_receiver!(opts.merge(env: env, obj: nil, transport: :mqtt, secondary: true))
    rescue StandardError => e
      mesh_ui_puts(text: "MQTT RX unavailable: #{e.class}; primary RX/TX continues. Use /transport to retry.")
    end
    primary[:thread]
  end

  # Records are generation tokens: queued callbacks and AI workers keep
  # the exact record, never resolve a replacement connection by kind.
  def mesh_stop_receivers!
    return unless PWN.const_defined?(:MeshReceivers)

    records = PWN::MeshReceivers
    # Invalidate all generations before waiting for any worker teardown.
    records.each { |record| record[:active] = false }
    records.each do |record| # rubocop:disable Style/CombinableLoops
      record[:thread]&.kill
      record[:thread]&.join
      mesh_disconnect(obj: record[:obj], transport: record[:transport]) if record[:secondary]
    rescue StandardError => e
      mesh_ui_puts(text: "MQTT RX close failed: #{e.class}")
    ensure
      record[:thread]&.kill
      record[:thread]&.join
    end
    records.clear
  end

  def mesh_start_receiver!(opts = {})
    env = opts[:env] || mesh_env_hash
    env = Marshal.load(Marshal.dump(env))
    obj = opts[:obj]
    ch = env[:channel] || {}
    active = ch[:active].to_s.to_sym
    slot = ch[active] || {}
    psks = mesh_channel_psks(env: env)
    psks = mesh_active_psks(env: env) if psks.empty?
    PWN.const_set(:MeshRxState, { last_from: nil, last_line: nil }) unless PWN.const_defined?(:MeshRxState)
    events = PWN.const_defined?(:MeshEvents) ? PWN::MeshEvents : Queue.new
    kind = opts[:transport]
    record = { obj: obj, transport: kind, env: env, active: true, secondary: opts[:secondary] }
    PWN.const_set(:MeshReceivers, []) unless PWN.const_defined?(:MeshReceivers)
    PWN::MeshReceivers << record
    enqueue = proc { |event| events << event.merge(obj: obj, connection: record) if record[:active] }
    interval = Float(opts.fetch(:heartbeat_interval, 30))
    raise ArgumentError, 'heartbeat interval must be positive and finite' unless interval.positive? && interval.finite?

    thread = Thread.new do
      if opts[:secondary]
        obj = mesh_connect_one(env: env, transport: kind)
        record[:obj] = obj
      end
      heartbeat = if obj.is_a?(Hash) && %i[serial bluetooth tcp].include?(kind)
                    Thread.new do
                      transport = { serial: Meshtastic::Serial, bluetooth: Meshtastic::Bluetooth, tcp: Meshtastic::TCP }.fetch(kind)
                      bytes = Meshtastic::ToRadio.new(heartbeat: Meshtastic::Heartbeat.new(nonce: 0)).to_proto
                      loop do
                        break if obj[:closing]

                        transport.send_to_radio({ "#{kind}_obj": obj, to_radio: bytes })
                        sleep interval
                      end
                    rescue StandardError => e
                      enqueue.call(text: "RX keepalive failed: #{e.class}: #{e.message}")
                    end
                  end
      mesh_subscribe(
        env: env,
        obj: obj,
        transport: kind,
        connection: record,
        region: slot[:region],
        topic: slot[:topic],
        psks: psks,
        on_message: proc { |msg| enqueue.call(msg: msg) }
      )
      enqueue.call(text: "#{kind} RX stopped: transport stream closed. Use /transport to reconnect.")
    rescue StandardError => e
      detail = "#{e.class}: #{e.message.to_s[0, 240]}"
      enqueue.call(text: "#{kind} RX failed: #{detail}; other connections continue. Use /transport to reconnect.")
    ensure
      record[:stopped] = true
      heartbeat&.kill
      heartbeat&.join
      mesh_disconnect(obj: obj, transport: kind) if kind == :mqtt && obj&.instance_variable_get(:@pwn_mesh_mqtt_owner)
    end
    record[:thread] = thread
    record
  end

  private :mesh_start_receiver!, :mesh_stop_receivers!

  def mesh_channel_psks(opts = {})
    return {} unless opts.is_a?(Hash)

    env = opts[:env] || mesh_env_hash
    ch = env[:channel] || {}
    psks = {}
    ch.each do |key, val|
      next if key.to_s == 'active'
      next unless val.is_a?(Hash)

      psk = val[:psk].to_s
      psks[key.to_s.to_sym] = psk unless psk.empty?
    end
    psks
  end

  def mesh_text_app?(opts = {})
    return false unless opts.is_a?(Hash)

    port = opts[:portnum]
    s = port.to_s
    %w[TEXT_MESSAGE_APP 1].include?(s)
  end

  def mesh_rx_text(opts = {})
    return '' unless opts.is_a?(Hash)

    payload = opts[:payload]
    return payload.dup.force_encoding(Encoding::UTF_8).scrub if payload.is_a?(String)
    return payload[:text].to_s if payload.is_a?(Hash) && payload[:text]

    ''
  end

  def mesh_format_node_id(opts = {})
    id = opts[:id]
    return format('!%08x', id) if id.is_a?(Integer) && (0..0xffffffff).cover?(id)

    text = id.to_s
    return text unless text.match?(/\A![0-9a-fA-F]{1,8}\z/)

    format('!%08x', text.delete_prefix('!').to_i(16))
  end

  private :mesh_format_node_id

  def mesh_self_node_id(opts = {})
    return '!00000b0b' unless opts.is_a?(Hash)

    obj = opts[:obj]
    obj = PWN.const_get(:MeshObj) if obj.nil? && PWN.const_defined?(:MeshObj)
    return mesh_format_node_id(id: obj[:my_node_num].to_i) if obj.is_a?(Hash) && !obj[:my_node_num].nil?

    mesh_mqtt_from(env: opts[:env], channel_name: opts[:channel_name])
  end

  # MQTT has no PhoneAPI node number. Use the configured sender, then the
  # connected radio, then an explicit node-shaped client id. Never replace
  # one of those with the library default !00000b0b.
  def mesh_mqtt_from(opts = {})
    env = opts[:env].is_a?(Hash) ? opts[:env] : {}
    configured = mesh_configured_from(env: env, channel_name: opts[:channel_name])
    return configured if configured

    radio = mesh_radio_self_id(obj: opts[:obj])
    return radio if radio

    client = mesh_configured_client_node_id(env: env)
    return client if client

    explicit = opts[:from]
    formatted = mesh_format_node_id(id: explicit) if explicit && !explicit.to_s.empty?
    return formatted if formatted.to_s.match?(/\A![0-9a-f]{8}\z/)

    '!00000b0b'
  end

  def mesh_configured_from(opts = {})
    env = opts[:env].is_a?(Hash) ? opts[:env] : {}
    channels = env[:channel]
    return unless channels.is_a?(Hash)

    names = [opts[:channel_name], channels[:active]].filter_map { |name| name.to_s unless name.to_s.empty? }.uniq
    names.each do |name|
      slot = channels[name.to_sym] || channels[name]
      next unless slot.is_a?(Hash) && !slot[:from].to_s.strip.empty?

      formatted = mesh_format_node_id(id: slot[:from])
      return formatted if formatted.match?(/\A![0-9a-f]{8}\z/)
    end
    nil
  end

  def mesh_configured_client_node_id(opts = {})
    env = opts[:env].is_a?(Hash) ? opts[:env] : {}
    mqtt = env[:mqtt]
    return unless mqtt.is_a?(Hash)

    text = mqtt[:client_id].to_s.delete('!')
    return unless text.match?(/\A[0-9a-fA-F]{1,8}\z/)

    mesh_format_node_id(id: text.to_i(16))
  end

  def mesh_radio_self_id(opts = {})
    candidates = [opts[:obj]]
    candidates << PWN::MeshObj if PWN.const_defined?(:MeshObj)
    candidates.concat(PWN::MeshReceivers.filter_map { |record| record[:obj] }) if PWN.const_defined?(:MeshReceivers)
    candidates.each do |candidate|
      next unless candidate.is_a?(Hash) && candidate[:my_node_num].is_a?(Integer)
      next unless candidate[:my_node_num].positive?

      return mesh_format_node_id(id: candidate[:my_node_num])
    end
    nil
  end

  def mesh_transport_label(opts = {})
    { 'serial' => 'Serial', 'bluetooth' => 'Bluetooth', 'tcp' => 'TCP', 'mqtt' => 'MQTT' }.fetch(opts[:transport].to_s, 'Unknown')
  end

  # A packet seen on the primary link and MQTT is shown as the primary
  # transport. MQTT is the label only when it is the only observation.
  def mesh_preferred_via(opts = {})
    vias = Array(opts[:vias]).map(&:to_s)
    vias.find { |via| %w[serial bluetooth tcp].include?(via) } || vias.first
  end

  def mesh_position_pair(opts = {})
    pos = opts[:position]
    return unless pos.is_a?(Hash)

    source = (pos[:location_source] || pos[:locationSource]).to_s
    lat_i = pos[:latitude_i] || pos[:latitudeI]
    lon_i = pos[:longitude_i] || pos[:longitudeI]
    if lat_i.nil? && lon_i.nil? && pos.key?(:latitude) && pos.key?(:longitude)
      lat = pos[:latitude].to_f
      lon = pos[:longitude].to_f
    elsif !lat_i.nil? && !lon_i.nil?
      lat = lat_i.to_i / 10_000_000.0
      lon = lon_i.to_i / 10_000_000.0
    else
      return
    end
    unset = source.empty? || %w[0 LOC_UNSET].include?(source)
    return if unset && lat.zero? && lon.zero?
    return unless lat.between?(-90.0, 90.0) && lon.between?(-180.0, 180.0)

    [lat, lon]
  end

  def mesh_position_state
    state = PWN.const_defined?(:MeshRxState) ? PWN::MeshRxState : {}
    PWN.const_set(:MeshRxState, state) unless PWN.const_defined?(:MeshRxState)
    state[:positions] ||= {}
    state[:position_mutex] ||= Mutex.new
    state
  end

  def mesh_store_position(opts = {})
    pair = mesh_position_pair(position: opts[:position])
    id = mesh_format_node_id(id: opts[:id])
    return unless pair && id.match?(/\A![0-9a-f]{8}\z/)

    state = mesh_position_state
    state[:position_mutex].synchronize do
      state[:positions][id] = pair
      state[:positions].shift while state[:positions].size > 1000
    end
    mesh_mark_details_dirty(id: id)
  end

  def mesh_remember_sender_position(opts = {})
    msg = opts[:msg]
    return unless msg.is_a?(Hash)

    packet = msg[:packet].is_a?(Hash) ? msg[:packet] : msg
    from = packet[:node_id_from] || packet[:from]
    decoded = packet[:decoded]
    mesh_store_position(id: from, position: decoded[:payload]) if decoded.is_a?(Hash) && %w[3 POSITION_APP].include?(decoded[:portnum].to_s)
    info = msg[:node_info] || msg[:nodeInfo] || packet[:node_info]
    mesh_store_position(id: info[:num] || from, position: info[:position]) if info.is_a?(Hash)
    return unless opts[:obj].is_a?(Hash)

    Array(opts[:obj][:proto_data]).each do |row|
      next unless row.is_a?(Hash) && row[:node_info].is_a?(Hash)

      mesh_store_position(id: row[:node_info][:num], position: row[:node_info][:position])
    end
  end

  def mesh_lookup_position(opts = {})
    id = mesh_format_node_id(id: opts[:id])
    state = PWN.const_defined?(:MeshRxState) ? PWN::MeshRxState : nil
    cached = state[:position_mutex].synchronize { state[:positions][id] } if state && state[:positions] && state[:position_mutex]
    return cached if cached
    return unless opts[:obj].is_a?(Hash)

    Array(opts[:obj][:proto_data]).each do |row|
      next unless row.is_a?(Hash) && row[:node_info].is_a?(Hash)
      next unless mesh_format_node_id(id: row[:node_info][:num]) == id

      pair = mesh_position_pair(position: row[:node_info][:position])
      return pair if pair
    end
    nil
  end

  def mesh_gps_field(opts = {})
    pair = mesh_lookup_position(id: opts[:id], obj: opts[:obj])
    return { label: 'GPS N/A' } unless pair

    coord = format('%<lat>.7f,%<lon>.7f', lat: pair[0], lon: pair[1])
    # maps.app.goo.gl and goo.gl/maps codes are minted by Google Share.
    # A locally invented short code does not resolve to this pin.
    { label: "#{coord} >> https://maps.google.com/?q=#{coord}" }
  end

  # Conversation focus highlights the message in view. Compose follows the last RX.
  def mesh_highlighted_message
    state = PWN.const_defined?(:MeshRxState) ? PWN::MeshRxState : nil
    return nil unless state.is_a?(Hash)

    messages = Array(state[:detail_rows])
    return nil if messages.empty?
    return messages.last if state[:selected].nil?

    messages.find { |msg| msg[:index] == state[:selected] } || messages.last
  end

  def mesh_details_message
    state = PWN.const_defined?(:MeshRxState) ? PWN::MeshRxState : nil
    messages = state.is_a?(Hash) ? Array(state[:detail_rows]) : []
    return nil if messages.empty?
    return mesh_highlighted_message if mesh_browsing?

    messages.reverse.find { |msg| msg[:received] }
  end

  def mesh_details_lines(opts = {})
    msg = opts[:message]
    width = [opts[:width].to_i, 1].max
    obj = opts[:obj]
    obj = PWN::MeshObj if obj.nil? && PWN.const_defined?(:MeshObj)
    env = opts[:env] || mesh_env_hash
    sender = msg ? msg[:from_id].to_s : ''
    receiver = msg ? msg[:to_id].to_s : ''
    channel = msg ? msg[:channel].to_s : ''
    sender_gps = msg ? mesh_gps_field(id: sender, obj: obj) : { label: 'GPS N/A' }
    receiver_gps = if msg && !receiver.empty? && !mesh_broadcast?(to: receiver)
                     mesh_gps_field(id: receiver, obj: obj)
                   else
                     { label: 'GPS N/A' }
                   end
    {
      sndr: mesh_party_lines(id: sender, gps: sender_gps, obj: obj, env: env, channel: channel, width: width),
      rcvr: mesh_party_lines(id: receiver, gps: receiver_gps, obj: obj, env: env, channel: channel,
                             broadcast: receiver.empty? || mesh_broadcast?(to: receiver), width: width)
    }
  end

  def mesh_party_lines(opts = {})
    width = opts[:width]
    id = opts[:id].to_s
    facts = if opts[:broadcast] || !id.match?(/\A![0-9a-f]{8}\z/)
              {}
            else
              mesh_node_facts(id: id, obj: opts[:obj], env: opts[:env], channel_name: opts[:channel])
            end
    node_id = if opts[:broadcast]
                name = opts[:channel].to_s
                name.empty? ? '—' : name
              elsif id.empty?
                '—'
              else
                id
              end
    rows = []
    rows.concat(mesh_value_rows(label: 'Node ID', value: node_id, width: width))
    rows.concat(mesh_gps_labeled_rows(label: opts[:gps], width: width))
    [
      ['Short Name', :short_name], ['Device Role', :role], ['Node #', :num], ['Last Heard', :last_heard],
      ['Hops Away', :hops], ['Uptime', :uptime], ['Security', :security], ['Public Key', :public_key]
    ].each do |label, key|
      rows.concat(mesh_value_rows(label: label, value: facts[key], width: width))
    end
    rows
  end

  def mesh_value_rows(opts = {})
    width = [opts[:width].to_i, 1].max
    value = opts[:value].to_s
    value = '—' if value.empty?
    prefix = "#{opts[:label]}: "
    return [{ text: "#{prefix}#{value}", label: prefix.rstrip }] if Unicode::DisplayWidth.of("#{prefix}#{value}") <= width

    [{ text: prefix.rstrip, label: prefix.rstrip }].concat(mesh_wrap_text(text: value, width: width).map { |line| { text: line } })
  end

  def mesh_gps_labeled_rows(opts = {})
    width = [opts[:width].to_i, 1].max
    label = opts[:label].is_a?(Hash) ? opts[:label][:label].to_s : opts[:label].to_s
    return mesh_value_rows(label: 'GPS', value: 'N/A', width: width) unless label.include?(' >> ')

    coord, url = label.split(' >> ', 2)
    prefix = 'GPS: '
    if Unicode::DisplayWidth.of("#{prefix}#{coord}") <= width
      [{ text: "#{prefix}#{coord}", label: 'GPS:', link: true, link_at: prefix.length, url: url }]
    else
      [{ text: 'GPS:', label: 'GPS:' }, { text: coord, link: true, url: url }]
    end
  end

  def mesh_node_facts(opts = {})
    id = mesh_format_node_id(id: opts[:id])
    info = mesh_node_info(id: id, obj: opts[:obj])
    num = id.delete_prefix('!').to_i(16)
    user = mesh_field(info, :user)
    user = user.to_h if user.respond_to?(:to_h) && !user.is_a?(Hash)
    user ||= mesh_node_user(obj: opts[:obj], num: num)
    user ||= mesh_node_user(obj: PWN::MeshObj, num: num) if PWN.const_defined?(:MeshObj) && PWN::MeshObj.is_a?(Hash)
    short = mesh_resolve_short_name(obj: opts[:obj], id: id, env: opts[:env], channel_name: opts[:channel_name])
    short = mesh_field(user, :short_name, :shortName) if short.to_s.empty?
    key = mesh_public_key_text(mesh_field(user, :public_key, :publicKey))
    metrics = mesh_field(info, :device_metrics, :deviceMetrics)
    {
      short_name: short.to_s.empty? ? nil : short.to_s,
      role: mesh_role_label(mesh_field(user, :role)),
      num: num.to_s,
      last_heard: mesh_last_heard_text(mesh_field(info, :last_heard, :lastHeard)),
      hops: mesh_hops_text(info),
      uptime: mesh_uptime_text(mesh_field(metrics, :uptime_seconds, :uptimeSeconds)),
      security: mesh_security_text(info: info, user: user, key: key),
      public_key: key
    }
  end

  def mesh_node_info(opts = {})
    id = mesh_format_node_id(id: opts[:id])
    return unless id.match?(/\A![0-9a-f]{8}\z/)

    candidates = []
    candidates << opts[:obj] if opts[:obj].is_a?(Hash)
    candidates << PWN::MeshObj if PWN.const_defined?(:MeshObj) && PWN::MeshObj.is_a?(Hash)
    if PWN.const_defined?(:MeshReceivers)
      Array(PWN::MeshReceivers).each do |record|
        next unless record.is_a?(Hash) && record[:obj].is_a?(Hash)

        candidates << record[:obj]
      end
    end
    found = nil
    candidates.each do |obj|
      next unless obj.is_a?(Hash)

      rows = obj[:rx_mutex] ? obj[:rx_mutex].synchronize { Array(obj[:proto_data]).dup } : Array(obj[:proto_data]).dup
      rows.each do |row|
        next unless row.is_a?(Hash)

        node = row[:node_info] || row[:nodeInfo]
        found = node if node.is_a?(Hash) && mesh_same_node?(left: node[:num], right: id)
      end
    end
    found
  end

  def mesh_field(obj, *keys)
    return if obj.nil?

    if obj.is_a?(Hash)
      keys.each do |key|
        return obj[key] if obj.key?(key)
        return obj[key.to_s] if obj.key?(key.to_s)
      end
      return
    end
    keys.each { |key| return obj.public_send(key) if obj.respond_to?(key) }
    nil
  end

  def mesh_role_label(role)
    return if role.nil? || role == ''

    name = role.is_a?(Integer) ? Meshtastic::Config::DeviceConfig::Role.lookup(role) : role
    text = name.to_s
    text.empty? ? nil : text
  rescue RangeError
    nil
  end

  def mesh_last_heard_text(value)
    return if value.nil? || value.to_i <= 0

    Time.at(value.to_i).getlocal.strftime('%Y-%m-%d %H:%M:%S%z')
  end

  def mesh_hops_text(info)
    return unless info

    (mesh_field(info, :hops_away, :hopsAway) || 0).to_i.to_s
  end

  def mesh_uptime_text(seconds)
    return unless seconds.is_a?(Numeric) && seconds >= 0

    left = seconds.to_i
    days, left = left.divmod(86_400)
    hours, left = left.divmod(3_600)
    mins, secs = left.divmod(60)
    parts = []
    parts << "#{days}d" if days.positive?
    parts << "#{hours}h" if hours.positive?
    parts << "#{mins}m" if mins.positive?
    parts << "#{secs}s" if parts.empty? || secs.positive?
    parts.join(' ')
  end

  def mesh_public_key_text(key)
    return if key.nil?

    raw = key.to_s.b
    raw = Base64.strict_decode64(raw) if raw.bytesize != 32 && raw.match?(%r{\A[A-Za-z0-9+/]+=*\z})
    return if raw.bytesize != 32 || raw.bytes.all?(&:zero?)

    raw.unpack1('H*')
  rescue ArgumentError
    nil
  end

  def mesh_security_text(opts = {})
    return unless opts[:info] || opts[:user]
    return 'PKI verified' if opts[:key] && mesh_field(opts[:info], :is_key_manually_verified, :isKeyManuallyVerified)
    return 'PKI' if opts[:key]

    'PSK'
  end

  # The coordinate is the link. Curses cannot hide a URL inside addstr.
  def mesh_gps_rows(opts = {})
    label = opts[:label].to_s
    width = [opts[:width].to_i, 1].max
    return [{ text: label }] unless label.include?(' >> ')

    coord, url = label.split(' >> ', 2)
    return [{ text: coord, url: url, link: true }] if width.positive?

    [{ text: 'GPS N/A' }]
  end

  def mesh_gps_hit(opts = {})
    win = opts[:win]
    text = opts[:text].to_s
    y = opts[:row].to_i
    x = 2
    y += win.begy if win.respond_to?(:begy)
    x += win.begx if win.respond_to?(:begx)
    { y: y, x: x, len: text.length, url: opts[:url].to_s }
  end

  def mesh_mouse_event
    warned = Warning.method(:warn)
    Warning.define_singleton_method(:warn) do |message, *args, **kwargs|
      next if message.to_s.include?('Curses::MouseEvent')

      kwargs.empty? ? warned.call(message, *args) : warned.call(message, *args, **kwargs)
    end
    Curses.getmouse if Curses.respond_to?(:getmouse)
  ensure
    Warning.define_singleton_method(:warn, warned) if warned
  end

  def mesh_open_gps_click
    event = mesh_mouse_event
    return unless event.respond_to?(:x) && event.respond_to?(:y)
    return unless event.respond_to?(:bstate)
    return if event.bstate.nobits?(Curses::BUTTON1_CLICKED | Curses::BUTTON1_PRESSED)

    mesh_open_gps_at(x: event.x, y: event.y)
  end

  def mesh_open_displayed_gps
    return unless PWN.const_defined?(:MeshRxState)

    hits = Array(PWN::MeshRxState[:gps_hits])
    pane = mesh_focus == :rcvr ? :rcvr : :sndr
    hit = hits.find { |row| row[:pane] == pane && row[:url].to_s.include?('maps.google.com') }
    hit ||= hits.find { |row| row[:url].to_s.include?('maps.google.com') }
    mesh_open_maps(url: hit[:url]) if hit
  end

  def mesh_open_gps_at(opts = {})
    hits = PWN.const_defined?(:MeshRxState) ? Array(PWN::MeshRxState[:gps_hits]) : []
    hit = hits.find { |row| opts[:y] == row[:y] && opts[:x] >= row[:x] && opts[:x] < row[:x] + row[:len].to_i }
    mesh_open_maps(url: hit[:url]) if hit
  end

  def mesh_maps_opener
    xdg = nil
    gio = nil
    ENV.fetch('PATH', '').split(File::PATH_SEPARATOR).each do |dir|
      candidate = File.join(dir, 'xdg-open')
      xdg ||= [candidate] if File.executable?(candidate) && !File.directory?(candidate)
      candidate = File.join(dir, 'gio')
      gio ||= [candidate, 'open'] if File.executable?(candidate) && !File.directory?(candidate)
    end
    xdg || gio
  end

  def mesh_open_maps(opts = {})
    url = opts[:url].to_s
    return unless url.match?(%r{\Ahttps://maps\.google\.com/\?q=-?\d+\.\d+,-?\d+\.\d+\z})

    argv = mesh_maps_opener
    unless argv
      mesh_ui_puts(text: 'No browser opener on PATH')
      return
    end
    pid = Process.spawn(*argv, url, out: File::NULL, err: File::NULL)
    Process.detach(pid)
  rescue StandardError => e
    mesh_ui_puts(text: "Map open failed: #{e.class}")
  end

  def mesh_mark_details_dirty(opts = {})
    msg = mesh_details_message
    return unless msg

    id = opts[:id].to_s
    return unless id == msg[:from_id].to_s || id == msg[:to_id].to_s

    state = PWN.const_defined?(:MeshRxState) ? PWN::MeshRxState : nil
    state[:details_dirty] = true if state.is_a?(Hash)
  end

  # One UI-thread paint. The subscribe callback must not refresh curses.
  def mesh_scroll_side(opts = {})
    focus = mesh_focus
    return unless %i[sndr rcvr].include?(focus)
    return unless PWN.const_defined?(:MeshRxState) && PWN::MeshRxState.is_a?(Hash)

    state = PWN::MeshRxState
    state[:side_scroll] ||= { sndr: 0, rcvr: 0 }
    span = state[:side_span].is_a?(Hash) ? state[:side_span][focus].to_i : 0
    current = state[:side_scroll][focus].to_i
    page = 4
    nxt = case opts[:key]
          when :up then current - 1
          when :down then current + 1
          when :page_up then current - page
          when :page_down then current + page
          when :home then 0
          else span
          end
    nxt = nxt.clamp(0, span)
    return if nxt == current

    state[:side_scroll][focus] = nxt
    state.delete(:details_signature)
    mesh_paint_details
  end

  def mesh_flush_details
    state = PWN.const_defined?(:MeshRxState) ? PWN::MeshRxState : nil
    return unless state.is_a?(Hash) && state[:details_dirty]

    state[:details_dirty] = false
    mesh_paint_details
  end

  def mesh_paint_details(opts = {})
    sndr = PWN.const_defined?(:MeshSndrWin) ? PWN::MeshSndrWin : nil
    rcvr = PWN.const_defined?(:MeshRcvrWin) ? PWN::MeshRcvrWin : nil
    pane = sndr || rcvr
    return unless pane

    width = pane.respond_to?(:maxx) ? [pane.maxx - 4, 1].max : 28
    message = mesh_details_message
    parts = mesh_details_lines(message: message, width: width, obj: opts[:obj])
    state = PWN.const_defined?(:MeshRxState) ? PWN::MeshRxState : nil
    state[:side_scroll] ||= { sndr: 0, rcvr: 0 } if state.is_a?(Hash)
    identity = message ? [message[:index], message[:from_id], message[:to_id], message[:via]].join("\0") : ''
    if state.is_a?(Hash) && state[:side_identity] != identity
      state[:side_scroll] = { sndr: 0, rcvr: 0 }
      state[:side_identity] = identity
    end
    offsets = state.is_a?(Hash) ? state[:side_scroll] : { sndr: 0, rcvr: 0 }
    signature = [offsets[:sndr], offsets[:rcvr], [parts[:sndr], parts[:rcvr]].flatten.map { |line| line[:text].to_s }.join("\n")].join("\n")
    return if state.is_a?(Hash) && state[:details_signature] == signature

    hits = []
    mesh_paint_side(win: sndr, title: 'SENDER', focus: :sndr, rows: parts[:sndr], hits: hits, pane: :sndr, offset: offsets[:sndr])
    mesh_paint_side(win: rcvr, title: 'RECEIVER', focus: :rcvr, rows: parts[:rcvr], hits: hits, pane: :rcvr, offset: offsets[:rcvr])
    state[:details_signature] = signature if state.is_a?(Hash)
    state[:gps_hits] = hits if state.is_a?(Hash)
  end

  def mesh_paint_side(opts = {})
    win = opts[:win]
    return unless win.respond_to?(:addstr) && (win.respond_to?(:erase) || win.respond_to?(:clear))

    width = [win.maxx - 4, 1].max
    rows = Array(opts[:rows])
    visible = [win.maxy - 2, 0].max
    span = [rows.size - visible, 0].max
    offset = opts[:offset].to_i.clamp(0, span)
    if PWN.const_defined?(:MeshRxState) && PWN::MeshRxState.is_a?(Hash) && opts[:focus]
      PWN::MeshRxState[:side_span] ||= {}
      PWN::MeshRxState[:side_span][opts[:focus]] = span
      PWN::MeshRxState[:side_scroll] ||= {}
      PWN::MeshRxState[:side_scroll][opts[:focus]] = offset
    end
    shown = rows.drop(offset).first(visible)
    paint = proc do
      if win.respond_to?(:erase)
        win.erase
      else
        win.clear
      end
      mesh_box!(win: win)
      active = mesh_focus == opts[:focus]
      title = active ? " #{opts[:title]} · active " : " #{opts[:title]} "
      win.setpos(0, 2)
      win.attron(mesh_pair(:title) | Curses::A_BOLD | (active ? Curses::A_REVERSE : 0)) if win.respond_to?(:attron)
      win.addstr(title[0, width])
      win.attroff(mesh_pair(:title) | Curses::A_BOLD | Curses::A_REVERSE) if win.respond_to?(:attroff)
      shown.each_with_index do |line, index|
        win.setpos(index + 1, 2)
        text = line[:text].to_s
        keep = text.match?(/\A-?\d+\.\d+,-?\d+\.\d+\z/) || line[:link]
        text = text[0, width] unless keep
        if line[:link] && win.respond_to?(:attron)
          at = line[:link_at].to_i
          prefix = text[0, at].to_s
          coord = text[at..] || ''
          unless prefix.empty?
            win.attron(mesh_pair(:category) | Curses::A_BOLD)
            win.addstr(prefix.rstrip)
            win.attroff(mesh_pair(:category) | Curses::A_BOLD)
            win.addstr(prefix[prefix.rstrip.length..])
          end
          win.attron(Curses::A_UNDERLINE)
          win.addstr(coord)
          win.attroff(Curses::A_UNDERLINE)
          hit = mesh_gps_hit(win: win, row: index + 1, text: coord, url: line[:url])
          hit[:x] += prefix.length
          hit[:pane] = opts[:pane]
          opts[:hits] << hit
        elsif line[:label] && win.respond_to?(:attron)
          label = text[0, line[:label].to_s.length]
          win.attron(mesh_pair(:category) | Curses::A_BOLD)
          win.addstr(label)
          win.attroff(mesh_pair(:category) | Curses::A_BOLD)
          win.addstr(text[label.length..].to_s)
        else
          win.addstr(text)
        end
      end
      win.refresh if win.respond_to?(:refresh)
    end
    if PWN.const_defined?(:MeshMutex)
      PWN::MeshMutex.synchronize(&paint)
    else
      paint.call
    end
  end

  # Wrap on ' · ' so a coordinate is never split by the pane edge.
  # A GPS field wider than the pane breaks only at ' >> '.
  def mesh_wrap_fields(opts = {})
    width = [opts[:width].to_i, 1].max
    fields = opts[:text].to_s.split(' · ')
    rows = [+'']
    fields.each do |field|
      pieces = if field.include?(' >> ') && Unicode::DisplayWidth.of(field) > width
                 coord, link = field.split(' >> ', 2)
                 [coord, link]
               else
                 [field]
               end
      pieces.each do |piece|
        link = piece.start_with?('http')
        joiner = if rows.last.empty?
                   ''
                 elsif link
                   ' >> '
                 else
                   ' · '
                 end
        if rows.last.empty?
          rows.last << (link ? ">> #{piece}" : piece)
        elsif Unicode::DisplayWidth.of(rows.last + joiner + piece) > width
          rows << +(link ? ">> #{piece}" : piece)
        else
          rows.last << "#{joiner}#{piece}"
        end
      end
    end
    rows
  end

  def mesh_paint_rx_meta(opts = {})
    win = opts[:win]
    width = [win.maxx - 2, 1].max
    win.attron(Curses.color_pair(opts[:color]) | Curses::A_BOLD)
    mesh_wrap_fields(text: opts[:header], width: width).each do |line|
      painted = " #{line}\n"
      mesh_note_rx_line(text: painted, color: opts[:color], bold: true, message: opts[:message]) unless opts[:record] == false
      next if opts[:skip_draw]
      next if mesh_rx_scrolled? && !opts[:force]

      win.addstr(painted)
    end
    win.attroff(Curses.color_pair(opts[:color]) | Curses::A_BOLD)
  end

  private :mesh_mqtt_from, :mesh_configured_from, :mesh_configured_client_node_id, :mesh_radio_self_id,
          :mesh_transport_label, :mesh_preferred_via, :mesh_position_pair, :mesh_position_state,
          :mesh_store_position, :mesh_remember_sender_position, :mesh_lookup_position, :mesh_gps_field, :mesh_gps_rows,
          :mesh_gps_hit, :mesh_mouse_event, :mesh_open_gps_click, :mesh_open_displayed_gps, :mesh_open_gps_at, :mesh_maps_opener, :mesh_open_maps,
          :mesh_highlighted_message, :mesh_details_message, :mesh_details_lines, :mesh_party_lines, :mesh_value_rows,
          :mesh_gps_labeled_rows, :mesh_node_facts, :mesh_node_info, :mesh_field, :mesh_role_label, :mesh_last_heard_text,
          :mesh_hops_text, :mesh_uptime_text, :mesh_public_key_text, :mesh_security_text, :mesh_mark_details_dirty,
          :mesh_flush_details, :mesh_paint_details,
          :mesh_wrap_fields, :mesh_paint_rx_meta

  def mesh_decorate_local_id(opts = {})
    return '' unless opts.is_a?(Hash)

    id = mesh_format_node_id(id: opts[:id])
    return id if id.empty?

    self_id = mesh_self_node_id(env: opts[:env], obj: opts[:obj])
    return "#{id} (ME)" if id.downcase == self_id.downcase

    id
  end

  def mesh_public_psk?(opts = {})
    return true unless opts.is_a?(Hash)

    psk = opts[:psk].to_s.strip
    psk.empty? || %w[none default aq==].include?(psk.downcase) || psk == '1PG7OiApB1nwvP+rz05pAQ=='
  end

  def mesh_channel_securely_encrypted?(opts = {})
    return false unless opts.is_a?(Hash)

    env = opts[:env] || mesh_env_hash
    name = opts[:channel].to_s
    return false if name.empty?

    slot = env.dig(:channel, name.to_sym)
    slot = env[:channel][name] if slot.nil? && env[:channel].is_a?(Hash)
    return false unless slot.is_a?(Hash)

    !mesh_public_psk?(psk: slot[:psk])
  end

  def mesh_ai_whitelisted?(opts = {})
    return false unless opts.is_a?(Hash)

    env = opts[:env] || mesh_env_hash
    name = opts[:channel].to_s
    return false if name.empty?

    Array(env[:ai_whitelist]).any? { |entry| entry.to_s.casecmp?(name) }
  end

  def mesh_ai_prompt(opts = {})
    return unless opts.is_a?(Hash)

    text = opts[:text].to_s.strip
    return unless text.match?(/\A@ai(\s|\z)/i)

    text.sub(/\A@ai\s*/i, '').strip
  end

  def mesh_broadcast?(opts = {})
    to = opts[:to].to_s.downcase.delete('!')
    to.empty? || to == 'ffffffff'
  end

  def mesh_reply_target_label(opts = {})
    to = opts[:to].to_s
    return to unless mesh_broadcast?(to: to)

    opts[:channel_name].to_s
  end

  def mesh_conversation_path(opts = {})
    env = opts[:env] || mesh_env_hash
    name = opts[:channel_name].to_s
    topic = opts[:topic].to_s.sub(%r{\Amsh/}, '')
    base = topic[%r{\A(.+/2/[ec]/[^/]+)(?:/[^/]+)?\z}, 1]
    return base if base
    return '' if name.empty?

    slot = env.dig(:channel, name.to_sym) || env.dig(:channel, name) || {}
    topic = slot[:topic].to_s
    topic = "2/e/#{name}/#" if topic.empty?
    topic = topic.sub(%r{/e/#\z}, "/e/#{name}/#").sub(%r{/(?:#|![0-9a-fA-F]{8})\z}, '')
    region = mesh_mqtt_region(env: env, region: slot[:region])
    topic.start_with?("#{region}/") ? topic : "#{region}/#{topic}"
  end

  private :mesh_conversation_path

  # Deduplicate logical packets, not text. Resolve radio slots and MQTT
  # channel hashes to the same network path before any AI side effects.
  def mesh_duplicate_packet?(opts = {})
    packet = opts[:packet]
    return false unless packet[:id].to_i.positive?

    state = PWN.const_defined?(:MeshRxState) ? PWN::MeshRxState : {}
    PWN.const_set(:MeshRxState, state) unless PWN.const_defined?(:MeshRxState)
    seen = state[:seen_packets] ||= {}
    path = mesh_conversation_path(env: opts[:env], channel_name: opts[:channel], topic: opts[:topic])
    scope = if path.empty?
              [opts[:obj]&.object_id, packet[:channel]]
            else
              path.sub(%r{(/2/[ec]/)([^/]+)\z}) { "#{Regexp.last_match(1)}#{Regexp.last_match(2).downcase}" }
            end
    data = packet[:decoded]
    key = [scope, opts[:from], opts[:to], packet[:id].to_i, data[:portnum].to_s,
           data[:payload], data[:reply_id].to_i, data[:emoji].to_i, packet[:pki_encrypted] == true]
    key[4] = 1 if mesh_text_app?(portnum: data[:portnum])
    now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    seen.delete_if { |_id, entry| now - entry[:at] > 300 }
    entry = seen[key]
    if entry
      entry[:via] |= [opts[:transport]]
      entry[:duplicate] = true
      return entry
    end
    entry = { at: now, via: [opts[:transport]], duplicate: false }
    seen[key] = entry
    seen.shift while seen.size > 1000
    entry
  end

  private :mesh_duplicate_packet?

  def mesh_refresh_rx_transport(opts = {})
    entry = opts[:entry]
    return unless entry.is_a?(Hash)

    label = mesh_transport_label(transport: mesh_preferred_via(vias: entry[:via]))
    state = PWN.const_defined?(:MeshRxState) ? PWN::MeshRxState : nil
    row = Array(state && state[:rows]).reverse.find { |item| item[:identity].equal?(entry) }
    return unless row && row[:transport_label] != label

    row[:transport_label] = label
    via = "#{row[:direction]} via #{label}"
    row[:header] = row[:header].to_s.sub(/ · (?:RX|TX) via [^·]+\z/, " · #{via}")
    detail = Array(state[:detail_rows]).find { |item| item[:index] == row[:detail_index] }
    detail[:via] = via if detail
    state.delete(:details_signature)
    mesh_repaint_rx_rows(rows: state[:rows])
    mesh_paint_details
  end

  def mesh_repaint_rx_rows(opts = {})
    return unless PWN.const_defined?(:MeshRxBodyWin) && PWN.const_defined?(:MeshMutex)

    win = PWN::MeshRxBodyWin
    return unless win.respond_to?(:clear)

    PWN::MeshMutex.synchronize do
      win.clear
      win.setpos(0, 0) if win.respond_to?(:setpos)
      width = [win.maxx - 2, 1].max
      Array(opts[:rows]).each do |row|
        win.attron(mesh_pair(:value))
        mesh_paint_rx_meta(win: win, color: row[:color], header: row[:header], record: false, force: true)
        mesh_wrap_text(text: row[:body], width: width - 1).each { |line| win.addstr(" #{line}\n") }
        win.addstr("\n")
        win.attroff(mesh_pair(:value))
      end
      win.refresh
    end
  end

  private :mesh_refresh_rx_transport, :mesh_repaint_rx_rows

  def mesh_handle_rx(opts = {})
    return unless opts.is_a?(Hash)

    msg = opts[:msg]
    return unless msg.is_a?(Hash)

    packet = msg[:packet].is_a?(Hash) ? msg[:packet] : msg
    decoded = packet[:decoded]
    mesh_remember_sender_position(msg: msg, obj: opts[:obj] || msg[:mesh_obj])
    return unless decoded.is_a?(Hash)

    if %w[5 ROUTING_APP].include?(decoded[:portnum].to_s)
      routing = decoded[:payload]
      routing = Meshtastic::Routing.decode(routing).to_h if routing.is_a?(String)
      reason = routing[:error_reason] if routing.is_a?(Hash)
      reason = Meshtastic::Routing::Error.lookup(reason) || reason if reason.is_a?(Integer)
      mesh_ui_puts(text: "TX failed: packet #{decoded[:request_id]}: #{reason}") if reason && !%w[0 NONE RATE_LIMIT_EXCEEDED].include?(reason.to_s)
      return
    end
    return unless mesh_text_app?(portnum: decoded[:portnum])

    env = opts[:env] || mesh_env_hash
    env = env.merge(dispatch_to_pwn_ai: mesh_env_hash[:dispatch_to_pwn_ai]) if opts[:connection]
    transport = opts[:transport] || msg[:mesh_transport]
    obj = opts[:obj] || msg[:mesh_obj] || (PWN.const_get(:MeshObj) if PWN.const_defined?(:MeshObj))
    idx = packet[:channel] || packet['channel']
    idx = nil if transport.to_s == 'mqtt'
    idx = nil unless idx.nil? || idx.is_a?(Integer) || (idx.is_a?(String) && idx.match?(/\A[0-7]\z/))
    idx = 0 if idx.nil? && %w[serial bluetooth tcp].include?((transport || mesh_bound_transport(env: env)).to_s)
    idx = idx.to_i unless idx.nil?
    channel_name = opts[:channel_name].to_s
    channel_name = msg[:mesh_channel_name].to_s if channel_name.empty? && msg.key?(:mesh_channel_name)
    channel_name = mesh_channel_name_for_index(index: idx, env: env, obj: obj) if channel_name.empty? && transport.to_s != 'mqtt' && !msg.key?(:mesh_channel_name)
    if channel_name.empty?
      topic = msg[:topic] || packet[:topic]
      channel_name = mesh_channel_name_from_topic(topic: topic)
    end
    channel_name = mesh_whitelist_name_for_index(env: env, obj: obj, index: idx) if channel_name.empty? && !idx.nil? && transport.to_s != 'mqtt' && !msg.key?(:mesh_channel_name)

    rx_text = mesh_rx_text(payload: decoded[:payload]).to_s
    return if rx_text.strip.empty?

    from_id = packet[:node_id_from].to_s
    from_id = packet[:from] if from_id.empty? && packet[:from]
    from_id = mesh_format_node_id(id: from_id)
    to = packet[:node_id_to].to_s
    to = packet[:to] if to.empty? && packet[:to]
    to = mesh_format_node_id(id: to)
    display_text = mesh_reaction_text(packet: packet, text: rx_text, from: from_id, channel: channel_name, index: idx, obj: obj)
    observed = mesh_duplicate_packet?(packet: packet, from: from_id, to: to, env: env, channel: channel_name, topic: msg[:topic] || packet[:topic], transport: transport, obj: obj)
    if !opts[:local] && observed.is_a?(Hash) && observed[:duplicate]
      mesh_refresh_rx_transport(entry: observed)
      return
    end

    unless opts[:local]
      last = obj.instance_variable_get(:@pwn_mesh_last_tx)
      last ||= PWN.const_defined?(:MeshLastTx) ? PWN.const_get(:MeshLastTx) : nil
      if last.is_a?(Hash) &&
         (!last[:id] || last[:id] == packet[:id]) &&
         from_id.downcase == last[:from].to_s.downcase &&
         rx_text == last[:text].to_s &&
         last[:at].is_a?(Time) && (Time.now - last[:at]) < 10
        return
      end
    end
    from_id = mesh_self_node_id(env: env, obj: obj) if opts[:local] && from_id.empty?
    dest = to
    dest = mesh_self_node_id(env: env, obj: obj) if dest.empty? && !opts[:local]
    dest_label = mesh_reply_target_label(to: dest, env: env, channel_name: channel_name)
    short_name = mesh_resolve_short_name(snapshot: msg[:mesh_short_name], obj: obj, mesh_obj: msg[:mesh_obj], id: from_id, env: env, channel_name: channel_name)
    short_name = mesh_pad_wide_field(text: short_name) if short_name
    from = mesh_decorate_local_id(id: from_id, env: env, obj: obj)
    dest_label = mesh_decorate_local_id(id: dest_label, env: env, obj: obj)
    path = mesh_conversation_path(env: env, channel_name: channel_name, topic: msg[:topic] || packet[:topic])
    unless path.empty?
      from = "#{path}/#{from}"
      dest_label = "#{path}/#{mesh_broadcast?(to: dest) ? '#' : dest_label}"
    end
    secondary = opts[:connection]&.dig(:secondary)
    unless opts[:local] || secondary || mesh_broadcast?(to: to) || from_id.empty?
      PWN.send(:remove_const, :MeshLastDm) if PWN.const_defined?(:MeshLastDm)
      PWN.const_set(:MeshLastDm, from_id)
    end
    unless opts[:local] || secondary || channel_name.empty?
      PWN.send(:remove_const, :MeshLastChannel) if PWN.const_defined?(:MeshLastChannel)
      PWN.const_set(:MeshLastChannel, channel_name)
    end

    if PWN.const_defined?(:MeshMutex) && PWN.const_defined?(:MeshRxBodyWin)
      mutex = PWN.const_get(:MeshMutex)
      state = PWN.const_defined?(:MeshRxState) ? PWN.const_get(:MeshRxState) : {}
      ts = Time.now.strftime('%Y-%m-%d %H:%M:%S%z')
      color = PWN::Runtime::REPL::Mesh.tone(role: opts[:local] ? :local : :peer)
      secure = packet[:pki_encrypted] == true || mesh_channel_securely_encrypted?(env: env, channel: channel_name)
      security_icon = secure ? '🔒' : '🔍'
      transport_label = mesh_transport_label(transport: transport)
      direction = opts[:local] ? 'TX' : 'RX'
      via = "#{direction} via #{transport_label}"
      header = ["#{ts} #{security_icon}", short_name, from.strip, dest_label.strip, via].compact.join(' · ')
      current_line = [header, via, display_text, packet[:id].to_i.positive? ? packet[:id] : Object.new]
      unless state[:last_line] == current_line
        rx_body_win = PWN.const_get(:MeshRxBodyWin)
        state[:detail_rows] ||= []
        index = (state[:detail_rows].last&.fetch(:index) || -1) + 1
        focused = mesh_focus == :conversation
        mutex.synchronize do
          width = [rx_body_win.maxx - 2, 1].max
          mesh_paint_rx_meta(win: rx_body_win, color: color, header: header, message: index, skip_draw: focused)
          rx_body_win.attron(mesh_pair(:value))
          mesh_wrap_text(text: display_text, width: width - 1).each do |line|
            painted = " #{line}\n"
            mesh_note_rx_line(text: painted, color: PWN::Runtime::REPL::Mesh.tone(role: :value), bold: false, message: index)
            rx_body_win.addstr(painted) unless focused || mesh_rx_scrolled?
          end
          mesh_note_rx_line(text: '', color: PWN::Runtime::REPL::Mesh.tone(role: :value), bold: false, message: index)
          rx_body_win.addstr("\n") unless focused || mesh_rx_scrolled?
          rx_body_win.attroff(mesh_pair(:value))
          rx_body_win.refresh unless focused
        end
        state[:rows] ||= []
        state[:rows] << { identity: observed, direction: direction, transport_label: transport_label, header: header, body: display_text, color: color, detail_index: index }
        state[:rows].shift while state[:rows].size > 200
        state[:detail_rows] << { index: index, from_id: from_id, to_id: dest, received: !opts[:local], via: via, channel: channel_name }
        state[:detail_rows].shift while state[:detail_rows].size > 200
        state[:last_line] = current_line
        state[:last_from] = from
        PWN.send(:remove_const, :MeshRxState) if PWN.const_defined?(:MeshRxState)
        PWN.const_set(:MeshRxState, state)
        mesh_repaint_conversation if focused
        mesh_paint_details(obj: obj)
      end
    end

    unless opts[:local] || decoded[:emoji].to_i.positive?
      mesh_maybe_dispatch_to_pwn_ai(
        env: env,
        obj: obj,
        transport: transport,
        connection: opts[:connection],
        text: rx_text,
        from: from_id,
        to: to,
        channel_name: channel_name,
        network_path: path,
        radio: idx
      )
    end
  rescue StandardError => e
    mesh_ui_puts(text: "RX display failed: #{e.class}: #{e.message}")
  end

  def mesh_reaction_text(opts = {})
    packet = opts[:packet]
    text = opts[:text]
    decoded = packet[:decoded]
    state = PWN.const_defined?(:MeshRxState) ? PWN.const_get(:MeshRxState) : {}
    PWN.const_set(:MeshRxState, state) unless PWN.const_defined?(:MeshRxState)
    messages = state[:messages] ||= {}
    obj = opts[:obj] || (PWN.const_get(:MeshObj) if PWN.const_defined?(:MeshObj))
    scope = [obj&.object_id, opts[:index].nil? ? [:channel, opts[:channel]] : [:radio, opts[:index].to_i]]
    id = packet[:id].to_i
    if decoded[:emoji].to_i.zero?
      messages[[scope, id]] = { from: opts[:from], text: text } if id.positive?
      messages.shift while messages.size > 1000
      return text unless decoded[:reply_id].to_i.positive?
    end

    original = messages[[scope, decoded[:reply_id].to_i]]
    original ||= mesh_reaction_original(reply_id: decoded[:reply_id], index: opts[:index], obj: opts[:obj])
    target = original ? "#{original[:from]} >> #{original[:text]}" : "original message unavailable (packet #{decoded[:reply_id].to_i})"
    if decoded[:emoji].to_i.positive?
      "Reacted to: \"#{target}\" with: #{text}."
    else
      "Replied to: \"#{target}\" with: #{text}"
    end
  end

  def mesh_reaction_original(opts = {})
    obj = opts[:obj] || (PWN.const_get(:MeshObj) if PWN.const_defined?(:MeshObj))
    return unless obj.is_a?(Hash) && opts[:reply_id].to_i.positive?
    return if opts[:index].nil?

    rows = obj[:rx_mutex] ? obj[:rx_mutex].synchronize { Array(obj[:proto_data]).dup } : Array(obj[:proto_data]).dup
    originals = rows.filter_map do |row|
      packet = row[:packet] if row.is_a?(Hash)
      next unless packet.is_a?(Hash) && packet[:id].to_i == opts[:reply_id].to_i
      next unless packet.fetch(:channel, 0).to_i == opts[:index].to_i

      data = packet[:decoded]
      next unless data.is_a?(Hash) && mesh_text_app?(portnum: data[:portnum]) && data[:emoji].to_i.zero?

      { from: mesh_format_node_id(id: packet[:node_id_from] || packet[:from]), text: mesh_rx_text(payload: data[:payload]).to_s }
    end.uniq
    originals.first if originals.size == 1
  end

  private :mesh_reaction_text, :mesh_reaction_original

  # Keep transport-independent peer/channel conversations in canonical
  # Sessions transcripts. The digest is a lookup key, never a session ID.
  def mesh_ai_session(opts = {})
    env = opts[:env]
    name = opts[:channel_name]
    slot = env.fetch(:channel, {})[name.to_sym] || env.fetch(:channel, {})[name] || {}
    scope = [opts[:network_path] || mesh_conversation_path(env: env, channel_name: name),
             mesh_psk_b64(psk: slot[:psk]), mesh_format_node_id(id: opts[:from]), mesh_format_node_id(id: opts[:to])]
    key = Digest::SHA256.hexdigest(JSON.generate(scope))
    path = File.join(PWN::AI::Sessions.sessions_dir, ".mesh-#{key}.session")
    session = nil
    File.open(path, File::RDWR | File::CREAT | File::NOFOLLOW, 0o600) do |file|
      file.flock(File::LOCK_EX)
      sid = file.read.strip
      return { id: sid, lease: PWN::AI::Sessions.activate(session_id: sid) } if sid.match?(PWN::AI::Sessions::SESSION_ID) && File.file?(File.join(PWN::AI::Sessions.sessions_dir, "#{sid}.jsonl"))

      session = PWN::AI::Sessions.create(source: 'pwn-mesh', active: true)
      file.rewind
      file.write(session[:id])
      file.truncate(file.pos)
      file.flush
      session
    end
  rescue Exception # rubocop:disable Lint/RescueException -- close a lease not transferred to the worker
    PWN::AI::Sessions.deactivate(lease: session&.dig(:lease))
    raise
  end

  private :mesh_ai_session

  def mesh_maybe_dispatch_to_pwn_ai(opts = {})
    return :skipped unless opts.is_a?(Hash)

    env = opts[:env] || mesh_env_hash
    return :skipped unless env[:dispatch_to_pwn_ai] == true

    obj = opts[:obj] || (PWN.const_get(:MeshObj) if PWN.const_defined?(:MeshObj))
    channel_name = opts[:channel_name].to_s
    if channel_name.empty? && !opts.key?(:channel_name) && !opts[:radio].nil?
      channel_name = mesh_channel_name_for_index(index: opts[:radio], env: env, obj: obj)
      channel_name = mesh_whitelist_name_for_index(env: env, obj: obj, index: opts[:radio]) if channel_name.empty?
    end
    return :skipped unless mesh_channel_securely_encrypted?(env: env, channel: channel_name)
    return :skipped unless mesh_ai_whitelisted?(env: env, channel: channel_name)

    text = mesh_ai_prompt(text: opts[:text])
    from = opts[:from].to_s
    return :skipped if text.to_s.empty? || from.empty?

    kind = opts[:transport] || mesh_bound_transport(env: env)
    return :skipped if from.downcase == mesh_self_node_id(env: env, obj: obj).downcase
    return :skipped if kind == :mqtt && !mesh_broadcast?(to: opts[:to])
    return :skipped if PWN.const_defined?(:MeshDispatchLock)

    PWN.const_set(:MeshDispatchLock, true)
    ch = env[:channel] || {}
    slot = ch[channel_name.to_sym] || ch[channel_name] || {}
    dest = mesh_broadcast?(to: opts[:to]) ? '!ffffffff' : from
    radio = opts[:radio]
    radio = mesh_radio_index_for_name(env: env, obj: obj, name: channel_name) if radio.nil?
    raw = defined?(PWN::Config::Env) && PWN::Config::Env.is_a?(Hash) ? PWN::Config::Env.dig(:ai, :active).to_s : ''
    engine = raw.empty? ? nil : raw.downcase.to_sym
    Thread.new do
      Thread.current.report_on_exception = false
      stage = 'AI'
      session = nil
      begin
        Thread.current[:pwn_swarm_engine] = nil
        session = mesh_ai_session(env: env, channel_name: channel_name, network_path: opts[:network_path], from: from, to: opts[:to])
        reply = PWN::AI::Agent::Loop.run(request: text, session_id: session[:id], nested: true, engine: engine)
        stage = 'TX'
        raise IOError, 'Origin connection closed; AI reply remains unsent.' if opts[:connection] && (!opts[:connection][:active] || opts[:connection][:stopped])

        mesh_send_text(
          env: env,
          obj: obj,
          transport: kind,
          connection: opts[:connection],
          from: mesh_self_node_id(env: env, obj: obj),
          to: dest,
          text: reply.to_s,
          channel_name: channel_name,
          radio: radio,
          region: slot[:region],
          topic: slot[:topic],
          channel: slot[:channel_num] || channel_name,
          psks: mesh_channel_psks(env: env)
        )
      rescue Exception => e # rubocop:disable Lint/RescueException -- a dead worker must not dump onto the mesh TUI
        begin
          mesh_ui_puts(text: "#{stage} failed: #{e.class}: #{e.message}", connection: opts[:connection])
        rescue Exception # rubocop:disable Lint/RescueException -- reporting the failure must not become a second thread dump
          nil
        end
      ensure
        begin
          PWN::AI::Sessions.deactivate(lease: session&.dig(:lease))
        rescue Exception # rubocop:disable Lint/RescueException -- lease cleanup must not replace the dispatch error
          nil
        end
        PWN.send(:remove_const, :MeshDispatchLock) if PWN.const_defined?(:MeshDispatchLock)
      end
    end
    :dispatched
  end

  def mesh_refresh_ui!(opts = {})
    env = opts[:env] || mesh_env_hash
    ch = env[:channel] || {}
    active = ch[:active].to_s.to_sym
    slot = ch[active] || {}
    region = slot[:region]
    topic = slot[:topic]
    channel_num = slot[:channel_num]
    link = mesh_link_label(env: env)
    PWN.send(:remove_const, :MeshTxPrompt) if PWN.const_defined?(:MeshTxPrompt)
    PWN.const_set(:MeshTxPrompt, 'pwn.mesh › ')
    epoch = PWN.const_defined?(:MeshTxEpoch) ? PWN.const_get(:MeshTxEpoch).to_i : 0
    PWN.send(:remove_const, :MeshTxEpoch) if PWN.const_defined?(:MeshTxEpoch)
    PWN.const_set(:MeshTxEpoch, epoch + 1)
    return env unless PWN.const_defined?(:MeshRxHeaderWin)

    win = PWN.const_get(:MeshRxHeaderWin)
    mutex = PWN.const_defined?(:MeshMutex) ? PWN.const_get(:MeshMutex) : Mutex.new
    active = ch[:active].to_s
    transport = mesh_bound_transport(env: env).to_s.upcase
    dispatch = env[:dispatch_to_pwn_ai] == true ? 'AI REPLIES ON' : 'AI REPLIES OFF'
    extra = PWN.const_defined?(:MeshReceivers) && PWN::MeshReceivers.any? { |record| record[:secondary] && record[:thread]&.alive? } ? ' + MQTT RX' : ''
    rx_header = " PWN / MESH     #{transport} RX/TX#{extra}   ·   #{active} "
    mutex.synchronize do
      win.clear
      mesh_box!(win: win)
      inner = [win.maxx - 2, 1].max
      win.attron(mesh_pair(:header) | Curses::A_BOLD)
      win.setpos(1, 1)
      win.addstr(rx_header.to_s[0, inner].ljust(inner))
      win.attroff(mesh_pair(:header) | Curses::A_BOLD)
      if win.maxy >= 5
        win.setpos(2, 2)
        win.addstr("#{link}   /   #{region}/#{topic}"[0, inner - 2])
        win.setpos(3, 2)
        win.attron(mesh_pair(:status)) do
          win.addstr("CHANNEL #{active}   ·   #{dispatch}   ·   /status"[0, inner - 2])
        end
      end
      win.refresh
    end
    env
  end

  # Reopen the Meshtastic session after a live /transport /device /channel change.
  def mesh_reconnect!(opts = {})
    env = opts[:env] || mesh_env_hash
    return :skipped unless PWN.const_defined?(:MeshObj)

    old = PWN.const_get(:MeshObj)
    mesh_stop_receivers!
    old_transport = PWN.const_defined?(:MeshTransport) ? PWN.const_get(:MeshTransport) : mesh_transport(env: env)
    begin
      mesh_disconnect(env: { transport: old_transport }, obj: old)
    rescue StandardError => e
      mesh_ui_puts(text: "[pwn-mesh] disconnect: #{e.class}: #{e.message}")
    end
    if PWN.const_defined?(:MeshSubThread)
      thr = PWN.const_get(:MeshSubThread)
      thr.kill if thr.respond_to?(:alive?) && thr.alive?
      PWN.send(:remove_const, :MeshSubThread)
    end
    PWN.send(:remove_const, :MeshObj)
    PWN.send(:remove_const, :MqttObj) if PWN.const_defined?(:MqttObj)
    obj = mesh_connect(env: env)
    PWN.const_set(:MeshObj, obj)
    PWN.const_set(:MqttObj, obj)
    mesh_start_rx!(env: env, obj: obj)
    mesh_refresh_ui!(env: env)
    :reconnected
  rescue StandardError => e
    mesh_ui_puts(text: "[pwn-mesh] reconnect failed: #{e.class}: #{e.message}")
    :failed
  end

  PWN_MESH_SLASH_COMMANDS = %w[
    /back /channel /device /help /menu /msg /status /toggle-dispatch-to-pwn-ai /transport
  ].freeze

  PWN_MESH_SLASH_SUBCOMMANDS = {
    '/channel' => %w[list],
    '/device' => %w[list],
    '/msg' => [],
    '/help' => [],
    '/back' => [],
    '/status' => [],
    '/toggle-dispatch-to-pwn-ai' => [],
    '/transport' => %w[list auto serial bluetooth tcp mqtt]
  }.freeze

  # Curses overlay rows for the pwn-mesh slash menu (Reline's dropdown is hidden by ncurses).
  def pwn_mesh_menu_rows(opts = {})
    line = opts[:line].to_s
    return [] unless line.start_with?('/')

    target = line.split(/\s+/, -1).last.to_s
    pwn_mesh_complete(target: target, line: line)
  end

  # TAB hits for pwn-mesh slash menus (commands, channel names, transports, devices).
  def pwn_mesh_complete(opts = {})
    target = opts[:target].to_s
    line = opts[:line].to_s
    line = target if line.empty?
    return [] unless line.start_with?('/')

    pwn_mesh_complete_command(target: target, line: line)
  end

  def pwn_mesh_complete_command(opts = {})
    line = opts[:line].to_s
    target = opts[:target].to_s
    tokens = line.split(/\s+/, -1)
    tokens = [''] if tokens.empty?
    if tokens.length <= 1
      prefix = tokens.first.to_s
      prefix = '/' if prefix.empty?
      return PWN_MESH_SLASH_COMMANDS.select { |c| c.start_with?(prefix) }
    end

    cmd = tokens.first
    sub_prefix = tokens.last.to_s
    env = mesh_env_hash
    pool =
      case cmd
      when '/channel'
        (%w[list] + mesh_channel_names(env: env)).uniq
      when '/msg'
        mesh_channel_names(env: env)
      when '/transport'
        %w[list auto serial bluetooth tcp mqtt]
      when '/device'
        (%w[list] + mesh_list_devices(env: env).map { |d| d.to_s.split.first }.compact).uniq
      else
        Array(PWN_MESH_SLASH_SUBCOMMANDS[cmd])
      end
    hits = pool.select { |s| sub_prefix.empty? || s.start_with?(sub_prefix) }
    hits = [target] if hits.empty? && !target.empty?
    hits
  end

  # Install Reline dropdown for pwn-mesh slash commands.
  def install_pwn_mesh_completer!(opts = {})
    return unless defined?(Reline)

    Thread.current[:pwn_ai_completer_pry] = opts[:pry]
    @pwn_ai_prev_completion_proc = Reline.completion_proc
    if Reline.respond_to?(:completer_word_break_characters)
      @pwn_ai_prev_word_break = Reline.completer_word_break_characters
      Reline.completer_word_break_characters = Reline.completer_word_break_characters.to_s.delete('/')
    end
    # Curses owns the TTY; Reline's completion dialog would paint off-screen.
    Reline.autocompletion = false
    Reline.completion_proc = proc do |target|
      line = Reline.respond_to?(:line_buffer) ? Reline.line_buffer.to_s : target.to_s
      pwn_mesh_complete(target: target, line: line)
    end
    Reline.completion_proc
  end

  # Run a leading-slash pwn-mesh command locally. Returns true when handled
  # (caller should not TX the line as mesh text).
  def pwn_mesh_dispatch_slash!(opts = {})
    request = opts[:request].to_s
    return false unless request.strip.start_with?('/')

    tokens = request.strip.split(/\s+/)
    cmd = tokens[0].to_s
    pi = opts[:pry]
    env = mesh_env_hash
    if ['/', '/menu'].include?(cmd)
      mesh_menu_root(pry: pi, env: env)
      return true
    end
    return false unless PWN_MESH_SLASH_COMMANDS.include?(cmd)

    args = tokens[1..]
    case cmd
    when '/help'
      mesh_ui_puts(text: pwn_mesh_help_text)
    when '/back'
      if pi.respond_to?(:config)
        PWN::Runtime::REPL.leave_special_mode!(pry: pi)
      else
        mesh_ui_puts(text: "[*] Type 'back' to leave pwn-mesh.")
      end
    when '/status'
      mesh_ui_puts(text: pwn_mesh_status_text(env: env))
    when '/channel'
      pwn_mesh_run_channel(args: args, env: env)
    when '/msg'
      pwn_mesh_run_msg(args: args, env: env)
    when '/transport'
      pwn_mesh_run_transport(args: args, env: env)
    when '/device'
      pwn_mesh_run_device(args: args, env: env)
    when '/toggle-dispatch-to-pwn-ai'
      pwn_mesh_run_toggle_dispatch(env: env)
    end
    true
  rescue StandardError => e
    mesh_ui_puts(text: "[pwn-mesh] #{cmd}: #{e.class}: #{e.message}")
    true
  end

  def pwn_mesh_help_text(opts = {})
    lines = [opts[:banner] || 'pwn-mesh commands:']
    PWN_MESH_SLASH_COMMANDS.each do |c|
      subs = Array(PWN_MESH_SLASH_SUBCOMMANDS[c])
      extra = ''
      extra = '|<name>' if c == '/channel'
      extra = ' [!nodeid|channel] <text>' if c == '/msg'
      extra = '|<path|address|host:port>' if c == '/device'
      extra = '|mqtt|serial|bluetooth|tcp' if c == '/transport' && !subs.include?('mqtt')
      lines << (subs.empty? ? "  #{c}#{extra}" : "  #{c} #{subs.join('|')}#{extra}")
    end
    lines << '  TAB: /… command menu · else send as mesh text'
    lines << '  Manual TX (including /msg) uses selected primary only; no dual TX.'
    lines << '  Configured MQTT adds RX. AI replies use first-arrival origin only; MQTT PKI DMs unsupported.'
    lines.join("\n")
  end

  def pwn_mesh_status_text(opts = {})
    env = opts[:env] || mesh_env_hash
    ch = env[:channel] || {}
    active = ch[:active].to_s
    slot = ch[active.to_sym] || ch[active] || {}
    transport = mesh_bound_transport(env: env)
    pin = mesh_transport(env: env)
    shown = pin == :auto ? "#{transport} (auto)" : transport.to_s
    [
      "active transport=#{shown} device=#{mesh_link_label(env: env)}",
      "primary RX/TX=#{transport}; additive MQTT RX=#{PWN.const_defined?(:MeshReceivers) && PWN::MeshReceivers.any? { |record| record[:secondary] && record[:thread]&.alive? } ? 'running' : 'off/stopped'}; no dual TX",
      "active channel=#{active.empty? ? '(none)' : active} region=#{slot[:region]} topic=#{slot[:topic]} ch=#{slot[:channel_num]}",
      "dispatch-to-pwn-ai=#{env[:dispatch_to_pwn_ai] == true ? 'on' : 'off'}"
    ].join("\n")
  end

  def pwn_mesh_run_toggle_dispatch(opts = {})
    return false unless opts.is_a?(Hash)

    env = opts[:env] || mesh_env_hash
    env[:dispatch_to_pwn_ai] = env[:dispatch_to_pwn_ai] != true
    persist_mesh_env(mesh: env)
    state = env[:dispatch_to_pwn_ai] ? 'on' : 'off'
    mesh_refresh_ui!(env: env)
    mesh_ui_puts(text: "[*] dispatch-to-pwn-ai=#{state} (encrypted + ai_whitelist + @ai; DMs if whitelisted)")
    env[:dispatch_to_pwn_ai]
  end

  def pwn_mesh_run_msg(opts = {})
    env = opts[:env] || mesh_env_hash
    tokens = Array(opts[:args]).map(&:to_s)
    if tokens.empty? && PWN.const_defined?(:MeshPendingDm) && PWN::MeshPendingDm
      pending = PWN::MeshPendingDm
      tokens = [pending[:to], pending[:text]]
    end
    names = mesh_channel_names(env: env)
    dest = nil
    channel_name = ''
    if tokens[0].to_s.match?(/\A![0-9a-fA-F]{8}\z/)
      dest = tokens.shift
      channel_name = env.dig(:channel, :active).to_s
    elsif names.any? { |n| n.casecmp?(tokens[0].to_s) }
      channel_name = names.find { |n| n.casecmp?(tokens[0].to_s) }.to_s
      tokens.shift
      dest = '!ffffffff'
    end
    dest = PWN.const_get(:MeshLastDm).to_s if dest.nil? && PWN.const_defined?(:MeshLastDm)
    if dest.nil? && PWN.const_defined?(:MeshLastChannel)
      channel_name = PWN.const_get(:MeshLastChannel).to_s
      dest = '!ffffffff'
    end
    text = tokens.join(' ').strip
    raise ArgumentError, 'usage: /msg [!nodeid|channel] <text>' if dest.to_s.empty? || text.empty?

    channel_name = PWN.const_get(:MeshLastChannel).to_s if channel_name.empty? && PWN.const_defined?(:MeshLastChannel)
    channel_name = env.dig(:channel, :active).to_s if channel_name.empty?
    ch = env[:channel] || {}
    slot = ch[channel_name.to_sym] || ch[channel_name] || {}
    obj = PWN.const_defined?(:MeshObj) ? PWN.const_get(:MeshObj) : nil
    mesh_send_text(
      env: env,
      obj: obj,
      from: mesh_self_node_id(env: env, obj: obj),
      to: dest,
      text: text,
      channel_name: channel_name,
      radio: mesh_radio_index_for_name(env: env, obj: obj, name: channel_name),
      region: slot[:region],
      topic: slot[:topic],
      channel: slot[:channel_num] || channel_name,
      psks: mesh_channel_psks(env: env)
    )
  end

  def pwn_mesh_run_channel(opts = {})
    args = Array(opts[:args]).map(&:to_s)
    env = opts[:env] || mesh_env_hash
    env[:channel] ||= {}
    names = mesh_channel_names(env: env)
    sub = args.join(' ').strip
    if sub.empty? || sub == 'list'
      active = env[:channel][:active].to_s
      choice = mesh_menu_pick(title: 'pwn-mesh channel', items: names, current: active)
      return names if choice.nil?

      sub = choice
    end

    raise "unknown channel #{sub.inspect} — try: #{names.join(', ')}" unless names.include?(sub)

    env[:channel][:active] = sub
    persisted = persist_mesh_env(mesh: env)
    mesh_reconnect!(env: env)
    msg = "active channel=#{sub}"
    msg = "#{msg} (session only)" unless persisted
    mesh_ui_puts(text: "[*] #{msg}")
    sub
  end

  def pwn_mesh_run_transport(opts = {})
    args = Array(opts[:args]).map(&:to_s)
    env = opts[:env] || mesh_env_hash
    names = %w[auto serial bluetooth tcp mqtt]
    sub = args[0].to_s.downcase
    if sub.empty? || sub == 'list'
      current = mesh_transport(env: env).to_s
      choice = mesh_menu_pick(title: 'pwn-mesh transport', items: names, current: current)
      return names if choice.nil?

      sub = choice
    end

    raise "unknown transport #{sub.inspect} — try: #{names.join(', ')}" unless names.include?(sub)

    env[:transport] = sub
    persisted = persist_mesh_env(mesh: env)
    mesh_reconnect!(env: env)
    msg = "active transport=#{sub} device=#{mesh_link_label(env: env)}"
    msg = "#{msg} (session only)" unless persisted
    mesh_ui_puts(text: "[*] #{msg}")
    sub
  end

  def pwn_mesh_run_device(opts = {})
    args = Array(opts[:args]).map(&:to_s)
    env = opts[:env] || mesh_env_hash
    sub = args.join(' ').strip
    if sub.empty? || sub == 'list'
      devices = mesh_list_devices(env: env).map { |d| d.to_s.split.first }.compact
      choice = mesh_menu_pick(title: 'pwn-mesh device', items: devices, current: mesh_link_label(env: env))
      return devices if choice.nil?

      sub = choice
    end

    case mesh_bound_transport(env: env)
    when :serial
      env[:serial] ||= {}
      env[:serial][:port] = sub
    when :bluetooth
      env[:bluetooth] ||= {}
      env[:bluetooth][:address] = sub.split.first
    when :tcp
      host, port = sub.split(':', 2)
      env[:tcp] ||= {}
      env[:tcp][:host] = host
      env[:tcp][:port] = port.to_i.positive? ? port.to_i : 4403
    else
      host, port = sub.split(':', 2)
      env[:mqtt] ||= {}
      env[:mqtt][:host] = host
      env[:mqtt][:port] = port.to_i.positive? ? port.to_i : 1883
    end
    persisted = persist_mesh_env(mesh: env)
    mesh_reconnect!(env: env)
    msg = "active device=#{mesh_link_label(env: env)}"
    msg = "#{msg} (session only)" unless persisted
    mesh_ui_puts(text: "[*] #{msg}")
    sub
  end

  # Write plugins.meshtastic from the live Env into ~/.pwn/pwn.yaml (vault).
  def persist_mesh_env(opts = {})
    mesh = opts[:mesh]
    mesh = mesh_env_hash if mesh.nil?
    return false unless mesh.is_a?(Hash)

    env_path = nil
    dec_path = nil
    if defined?(PWN::Config::Env) && PWN::Config::Env.is_a?(Hash)
      env_path = PWN::Config::Env.dig(:driver_opts, :pwn_env_path)
      dec_path = PWN::Config::Env.dig(:driver_opts, :pwn_dec_path)
    end
    env_path = env_path.to_s.strip
    env_path = File.join(Dir.home, '.pwn', 'pwn.yaml') if env_path.empty?
    dec_path = dec_path.to_s.strip
    dec_path = "#{env_path}.decryptor" if dec_path.empty?
    return false unless File.exist?(env_path)

    PWN::Vault.update(file: env_path, decryptor_file: dec_path) do |cfg|
      cfg[:runtime] = {} unless cfg[:runtime].is_a?(Hash)
      cfg[:runtime][:repl] = {} unless cfg[:runtime][:repl].is_a?(Hash)
      dst = cfg[:runtime][:repl][:mesh]
      dst = {} unless dst.is_a?(Hash)
      mesh.each do |key, val|
        k = key.respond_to?(:to_sym) ? key.to_sym : key
        if dst[k].is_a?(Hash) && val.is_a?(Hash)
          nested = dst[k].dup
          val.each do |nk, nv|
            nested[nk.respond_to?(:to_sym) ? nk.to_sym : nk] = nv
          end
          dst[k] = nested
        else
          dst[k] = val
        end
      end
      cfg[:runtime][:repl][:mesh] = dst
    end
    true
  rescue StandardError => e
    mesh_ui_puts(text: "[pwn-mesh] persist skipped: #{e.class}")
    false
  end

  private :mesh_transport, :mesh_bound_transport, :mesh_layout, :mesh_drop_win, :mesh_place_win, :mesh_sync_screen, :mesh_apply_resize, :mesh_relayout!, :mesh_box!, :mesh_mqtt_region, :mesh_mqtt_topic, :mesh_active_psks, :mesh_device_channel_meta, :mesh_device_channels
  private :mesh_radio_channel, :mesh_radio_index_for_name, :mesh_channel_name_for_index, :mesh_unassigned_slot_map, :mesh_psk_b64, :mesh_psk_same?, :mesh_env_channel_name_for_psk, :mesh_whitelist_name_for_index, :mesh_channel_name_from_topic, :mesh_link_label
  private :mesh_connect_one, :mesh_connect, :mesh_mqtt_tls?, :mesh_subscribe, :mesh_text_payload_max, :mesh_payload_fits?, :mesh_text_chunks, :mesh_tx_row_ready?, :mesh_tx_outcome, :mesh_wait_tx_slot, :mesh_send_text, :mesh_disconnect, :mesh_compose_send, :mesh_channel_names, :mesh_env_hash
  private :mesh_submit, :mesh_console_loop, :mesh_drain_events, :mesh_draw_input, :mesh_wrap_text, :mesh_ui_puts, :mesh_menu_root, :mesh_list_devices,
          :mesh_browsing?, :mesh_info_focus?, :mesh_scroll_side, :mesh_side_panes?, :mesh_focus_order, :mesh_focus_hint,
          :mesh_focus, :mesh_set_focus, :mesh_toggle_focus, :mesh_mark_pane_titles, :mesh_paint_focus_titles,
          :mesh_mark_side_title, :mesh_paint_side,
          :mesh_note_rx_line, :mesh_rx_scrolled?, :mesh_conversation_page, :mesh_scroll_conversation,
          :mesh_select_conversation?, :mesh_reveal_selected, :mesh_repaint_conversation
  private :mesh_start_rx!, :mesh_channel_psks, :mesh_text_app?, :mesh_rx_text, :mesh_self_node_id, :mesh_decorate_local_id, :mesh_public_psk?, :mesh_channel_securely_encrypted?
  private :mesh_ai_whitelisted?, :mesh_ai_prompt, :mesh_broadcast?, :mesh_reply_target_label, :mesh_handle_rx, :mesh_maybe_dispatch_to_pwn_ai, :mesh_refresh_ui!, :mesh_reconnect!
  private :pwn_mesh_complete_command, :pwn_mesh_help_text, :pwn_mesh_status_text, :pwn_mesh_run_toggle_dispatch, :pwn_mesh_run_msg, :pwn_mesh_run_channel, :pwn_mesh_run_transport, :pwn_mesh_run_device
end
