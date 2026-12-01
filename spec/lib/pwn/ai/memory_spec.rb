# frozen_string_literal: true

require 'spec_helper'
require 'tmpdir'
require 'fileutils'

RSpec.describe PWN::AI::Memory do
  describe 'atomic publication' do
    include_context 'pwn tmp sandbox'

    let(:path) { described_class::MEMORY_FILE }

    it 'commits the reviewed entry without consuming an existing temporary file' do
      old_tmp = File.join(@tmp, ".memory.json.#{Process.pid}.tmp")
      File.write(old_tmp, 'unrelated contents')
      File.write(path, '{"before":{"value":"original"}}')

      described_class.remember(key: :reviewed, value: 'approved')

      expect(described_class.load.transform_values { |entry| entry[:value] }).to eq(before: 'original', reviewed: 'approved')
      expect(File).to exist(old_tmp)
      expect(File.read(old_tmp)).to eq('unrelated contents')
      expect(Dir.children(@tmp)).to contain_exactly('memory.json', 'memory.json.write.lock', File.basename(old_tmp))
    end

    it 'leaves an occupied candidate and the current store untouched if exclusive creation fails' do
      allow(SecureRandom).to receive(:hex).and_return('reserved')
      candidate = File.join(@tmp, '.memory.json.reserved.tmp')
      File.write(candidate, 'reserved contents')
      original = '{"before":{"value":"original"}}'
      File.write(path, original)

      expect { described_class.remember(key: :reviewed, value: 'approved') }.to raise_error(Errno::EEXIST)
      expect(File.read(candidate)).to eq('reserved contents')
      expect(File.read(path)).to eq(original)
    end

    it 'discards the private temporary file and leaves the original intact when rename fails' do
      original = '{"before":{"value":"original"}}'
      File.write(path, original)
      allow(File).to receive(:rename).with(anything, path) do |tmp, _path|
        expect(File.dirname(tmp)).to eq(File.dirname(path))
        expect(File.stat(tmp).mode & 0o077).to eq(0)
        expect(JSON.parse(File.read(tmp)).dig('reviewed', 'value')).to eq('approved')
        raise Errno::EIO
      end

      expect { described_class.remember(key: :reviewed, value: 'approved') }.to raise_error(Errno::EIO)
      expect(File.read(path)).to eq(original)
      expect(Dir.children(@tmp)).to contain_exactly('memory.json', 'memory.json.write.lock')
    end
  end

  describe 'store transactions' do
    include_context 'pwn tmp sandbox'

    it 'serializes concurrent read modify write and allows nested methods' do
      threads = 4.times.map do |worker|
        Thread.new { 10.times { |index| described_class.remember(key: "worker_#{worker}_#{index}", value: index) } }
      end
      threads.each(&:value)
      expect(described_class.load.keys.grep(/worker_/).size).to eq(40)
      described_class.transaction do
        described_class.forget(key: 'worker_0_0')
        described_class.lean!
      end
      expect(described_class.load.keys.map(&:to_s)).not_to include('worker_0_0')
    end

    it 'serializes mistake writers in separate processes on the permanent inode' do
      children = 3.times.map do |worker|
        fork do
          8.times do |index|
            PWN::AI::Agent::Learning::Mistakes.record(tool: "fixture_#{worker}_#{index}", error: 'fixture failure')
          end
          exit! 0
        end
      end
      children.each { |pid| expect(Process.wait2(pid).last.exitstatus).to eq(0) }
      expect(PWN::AI::Agent::Learning::Mistakes.load.size).to eq(24)
    end

    it 'keeps external Learning memory rewrites inside a transaction' do
      described_class.remember(key: :fixture, value: 'retained')
      allow(described_class).to receive(:save).and_wrap_original do |original, options|
        expect(described_class.transaction_owned?).to be(true)
        original.call(options)
      end
      allow(PWN::AI::Memory::Index).to receive(:available?).and_return(false)
      PWN::AI::Agent::Learning::Learning.consolidate
      PWN::AI::Agent::Learning::Learning.purge_noise
    end

    it 'does not expire a refreshed key from an old snapshot' do
      described_class.remember(key: :refresh, value: 'old')
      stale = described_class.load
      described_class.remember(key: :refresh, value: 'new')
      described_class.send(:archive_expired!, rows: stale)
      expect(described_class.load[:refresh][:value]).to eq('new')
    end

    it 'refuses corrupt mistake input instead of overwriting it' do
      path = PWN::AI::Agent::Learning::Mistakes::MISTAKES_FILE
      FileUtils.mkdir_p(File.dirname(path))
      File.write(path, '{corrupt')
      expect { PWN::AI::Agent::Learning::Mistakes.record(tool: 'fixture', error: 'failure') }.to raise_error(JSON::ParserError)
      expect(File.read(path)).to eq('{corrupt')
    end
  end

  it 'should display information for authors' do
    authors_response = PWN::AI::Memory
    expect(authors_response).to respond_to :authors
  end

  it 'should display information for existing help method' do
    help_response = PWN::AI::Memory
    expect(help_response).to respond_to :help
  end

  it 'should support remember/recall/forget/clear' do
    tmp = Dir.mktmpdir
    stub_const('PWN::AI::Memory::MEMORY_FILE', File.join(tmp, 'memory.json'))
    PWN::AI::Memory.clear(force: true)
    PWN::AI::Memory.remember(key: :test_fact, value: 'pwn-ai test memory', category: :fact)
    res = PWN::AI::Memory.recall(query: 'test')
    expect(res.keys).to include(:test_fact)
    PWN::AI::Memory.forget(key: :test_fact)
    expect(PWN::AI::Memory.recall(query: 'test').keys).to be_empty
  ensure
    FileUtils.rm_rf(tmp) if tmp
  end

  it 'refuses empty overwrite of a non-empty memory.json without force' do
    tmp = Dir.mktmpdir
    path = File.join(tmp, 'memory.json')
    stub_const('PWN::AI::Memory::MEMORY_FILE', path)
    PWN::AI::Memory.remember(key: :keep_me, value: 'important', category: :lesson)
    before = File.read(path)
    res = PWN::AI::Memory.save(mem: {})
    expect(File.read(path)).to eq(before)
    expect(res.keys).to include(:keep_me)
    PWN::AI::Memory.save(mem: {}, force: true)
    expect(File.read(path).strip).to eq('{}')
  ensure
    FileUtils.rm_rf(tmp) if tmp
  end

  it 'enforces VALUE_MAX_CHARS on remember' do
    tmp = Dir.mktmpdir
    stub_const('PWN::AI::Memory::MEMORY_FILE', File.join(tmp, 'memory.json'))
    PWN::AI::Memory.clear(force: true)
    long = 'x' * (PWN::AI::Memory::VALUE_MAX_CHARS + 50)
    PWN::AI::Memory.remember(key: :long_val, value: long, category: :fact)
    v = PWN::AI::Memory.load[:long_val][:value]
    expect(v.bytesize).to be <= (PWN::AI::Memory::VALUE_MAX_CHARS + 20)
    expect(v).to include('[compacted]')
  ensure
    FileUtils.rm_rf(tmp) if tmp
  end

  it 'refuses forget/clear on protected keys without force' do
    tmp = Dir.mktmpdir
    stub_const('PWN::AI::Memory::MEMORY_FILE', File.join(tmp, 'memory.json'))
    PWN::AI::Memory.clear(force: true)
    PWN::AI::Memory.remember(key: :operator_pref_test, value: 'keep', category: :preference)
    PWN::AI::Memory.remember(key: :process_sop_test, value: 'keep', category: :lesson)
    expect { PWN::AI::Memory.forget(key: :operator_pref_test) }.to raise_error(/protected/)
    expect { PWN::AI::Memory.forget(key: :process_sop_test) }.to raise_error(/protected/)
    expect { PWN::AI::Memory.clear }.to raise_error(/force:true/)
    expect(PWN::AI::Memory.forget(key: :operator_pref_test, force: true)).to be true
    expect(PWN::AI::Memory.load.keys).not_to include(:operator_pref_test)
  ensure
    FileUtils.rm_rf(tmp) if tmp
  end

  it 'recall begins at previous assistant response and walks backward in-session' do
    mem_tmp = Dir.mktmpdir('pwn-mem')
    sess_tmp = Dir.mktmpdir('pwn-sess')
    stub_const('PWN::AI::Memory::MEMORY_FILE', File.join(mem_tmp, 'memory.json'))
    stub_const('PWN::AI::Sessions::SESSIONS_DIR', sess_tmp)
    PWN::AI::Memory.clear(force: true)

    # Durable entry (should trail session turns when room remains).
    PWN::AI::Memory.remember(key: :durable_fact, value: 'persistent knowledge', category: :fact)

    sess = PWN::AI::Sessions.create(title: 'recall-order-test')
    sid = sess[:id]
    # Empty / invalid should be skipped.
    PWN::AI::Sessions.append(session_id: sid, role: 'user', content: '')
    PWN::AI::Sessions.append(session_id: sid, role: 'user', content: '   ')
    PWN::AI::Sessions.append(session_id: sid, role: 'user', content: 'first user question')
    PWN::AI::Sessions.append(session_id: sid, role: 'assistant', content: 'first assistant answer')
    PWN::AI::Sessions.append(session_id: sid, role: 'user', content: 'second user question')
    PWN::AI::Sessions.append(session_id: sid, role: 'assistant', content: 'second assistant answer PREVIOUS')
    # Current user turn after previous response — not older than previous, so excluded.
    PWN::AI::Sessions.append(session_id: sid, role: 'user', content: 'third current user')
    PWN::AI::Sessions.append(session_id: sid, role: 'assistant', content: '') # empty invalid

    turns = PWN::AI::Memory.session_turns(session_id: sid, limit: 20)
    expect(turns.first[:value]).to eq('second assistant answer PREVIOUS')
    expect(turns.first[:role]).to eq('assistant')
    expect(turns.first[:source]).to eq('session_backward')
    values = turns.map { |t| t[:value] }
    expect(values).to eq(
      [
        'second assistant answer PREVIOUS',
        'second user question',
        'first assistant answer',
        'first user question'
      ]
    )
    expect(values).not_to include('third current user')
    expect(values).not_to include('')

    res = PWN::AI::Memory.recall(session_id: sid, limit: 10)
    keys = res.keys
    expect(keys.first.to_s).to match(/session_turn_#{sid}_/)
    expect(res[keys.first][:value]).to eq('second assistant answer PREVIOUS')
    # durable fills after session
    expect(keys).to include(:durable_fact)

    # category: :session → session only
    only_sess = PWN::AI::Memory.recall(session_id: sid, category: :session, limit: 10)
    expect(only_sess.keys).not_to include(:durable_fact)
    expect(only_sess.values.map { |v| v[:value] }.first).to eq('second assistant answer PREVIOUS')

    # include_session:false keeps durable-only path for to_context
    durable_only = PWN::AI::Memory.recall(session_id: sid, include_session: false, limit: 10)
    expect(durable_only.keys).to eq([:durable_fact])

    ctx = PWN::AI::Memory.to_context(limit: 5)
    expect(ctx).to include('durable_fact')
    expect(ctx).not_to include('second assistant answer PREVIOUS')
  ensure
    FileUtils.rm_rf(mem_tmp) if mem_tmp
    FileUtils.rm_rf(sess_tmp) if sess_tmp
  end

  it 'recent_dialog returns chronological prior user/assistant pairs' do
    mem_tmp = Dir.mktmpdir('pwn-mem')
    sess_tmp = Dir.mktmpdir('pwn-sess')
    stub_const('PWN::AI::Memory::MEMORY_FILE', File.join(mem_tmp, 'memory.json'))
    stub_const('PWN::AI::Sessions::SESSIONS_DIR', sess_tmp)
    PWN::AI::Memory.clear(force: true)
    sid = 'dialog_spec'
    PWN::AI::Sessions.create(id: sid, title: 'dialog-spec')
    PWN::AI::Sessions.append(session_id: sid, role: 'user', content: 'first user')
    PWN::AI::Sessions.append(session_id: sid, role: 'assistant', content: 'first asst')
    PWN::AI::Sessions.append(session_id: sid, role: 'user', content: 'THIS WAS MY LAST REQUEST')
    PWN::AI::Sessions.append(session_id: sid, role: 'assistant', content: 'second asst')

    dialog = PWN::AI::Memory.recent_dialog(session_id: sid, pairs: 1)
    expect(dialog.map { |d| d[:role] }).to eq(%w[user assistant])
    expect(dialog[0][:content]).to eq('THIS WAS MY LAST REQUEST')
    expect(dialog[1][:content]).to eq('second asst')

    expect(PWN::AI::Memory.prior_user_message(session_id: sid)[:content]).to eq('THIS WAS MY LAST REQUEST')
    expect(PWN::AI::Memory.prior_assistant_message(session_id: sid)[:content]).to eq('second asst')
  ensure
    FileUtils.rm_rf(mem_tmp) if mem_tmp
    FileUtils.rm_rf(sess_tmp) if sess_tmp
  end

  it 'find_turn_pair matches a quoted earlier utterance and skips meta recall pairs' do
    mem_tmp = Dir.mktmpdir('pwn-mem')
    sess_tmp = Dir.mktmpdir('pwn-sess')
    stub_const('PWN::AI::Memory::MEMORY_FILE', File.join(mem_tmp, 'memory.json'))
    stub_const('PWN::AI::Sessions::SESSIONS_DIR', sess_tmp)
    PWN::AI::Memory.clear(force: true)
    sid = 'pair_spec'
    PWN::AI::Sessions.create(id: sid, title: 'pair-spec')
    PWN::AI::Sessions.append(session_id: sid, role: 'user', content: 'howdy ho from down below!')
    PWN::AI::Sessions.append(session_id: sid, role: 'assistant', content: 'Howdy ho right back! System is up.')
    PWN::AI::Sessions.append(session_id: sid, role: 'user', content: 'what did I just say?')
    PWN::AI::Sessions.append(session_id: sid, role: 'assistant', content: "You just said:\n\nhowdy ho from down below!")
    PWN::AI::Sessions.append(session_id: sid, role: 'user', content: 'and what did you say when I said that?')
    PWN::AI::Sessions.append(
      session_id: sid,
      role: 'assistant',
      content: "Immediately prior user message:\nwhat did I just say?\n\nImmediately prior assistant response:\nYou just said:\n\nhowdy ho from down below!"
    )

    pairs = PWN::AI::Memory.turn_pairs(session_id: sid, pairs: 6)
    expect(pairs.length).to eq(3)

    hit = PWN::AI::Memory.find_turn_pair(session_id: sid, match: 'howdy ho from down below!')
    expect(hit).not_to be_nil
    expect(hit[:user_content]).to eq('howdy ho from down below!')
    expect(hit[:assistant_content]).to include('Howdy ho right back')

    non_meta = PWN::AI::Memory.find_turn_pair(session_id: sid, skip_meta: true)
    expect(non_meta[:user_content]).to eq('howdy ho from down below!')
    expect(non_meta[:assistant_content]).to include('Howdy ho right back')

    expect(PWN::AI::Memory.prior_assistant_message(session_id: sid, skip_meta: true)[:content]).to include('Howdy ho right back')
  ensure
    FileUtils.rm_rf(mem_tmp) if mem_tmp
    FileUtils.rm_rf(sess_tmp) if sess_tmp
  end

  it 'lean! drops expired session_* but keeps protected prefixes' do
    tmp = Dir.mktmpdir
    stub_const('PWN::AI::Memory::MEMORY_FILE', File.join(tmp, 'memory.json'))
    PWN::AI::Memory.clear(force: true)
    PWN::AI::Memory.remember(key: :operator_pref_x, value: 'pref', category: :preference)
    PWN::AI::Memory.remember(key: :session_old, value: 'ephemeral', category: :fact)
    mem = PWN::AI::Memory.load
    mem[:session_old][:timestamp] = (Time.now.utc - (PWN::AI::Memory::EPHEMERAL_TTL_SECS + 100)).iso8601
    PWN::AI::Memory.save(mem: mem)
    res = PWN::AI::Memory.lean!
    expect(res[:removed]).to be >= 1
    expect(PWN::AI::Memory.load.keys).to include(:operator_pref_x)
    expect(PWN::AI::Memory.load.keys).not_to include(:session_old)
  ensure
    FileUtils.rm_rf(tmp) if tmp
  end
end
