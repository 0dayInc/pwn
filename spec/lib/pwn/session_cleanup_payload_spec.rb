# frozen_string_literal: true

require 'spec_helper'
require File.expand_path('../../../lib/pwn/ai/sessions/cleanup', __dir__)

RSpec.describe PWN::AI::Sessions::Cleanup do
  include_context 'pwn tmp sandbox'

  let(:id) { '20200101_010203_abcdef12' }
  let(:title) { "pwn-ai session #{id}" }
  let(:path) { File.join(PWN::AI::Sessions.sessions_dir, "#{id}.jsonl") }
  let(:meta_path) { path.sub('.jsonl', '.meta.json') }

  before do
    allow(Dir).to receive(:home).and_return(File.join(@tmp, 'home'))
    FileUtils.mkdir_p(File.join(Dir.home, '.pwn'))
    stub_const('PWN::AI::Agent::Learning::Learning::LEARNING_FILE', File.join(Dir.home, '.pwn', 'learning.jsonl'))
    PWN::AI::Sessions.create(id: id)
  end

  def metadata(value)
    File.write(meta_path, JSON.generate({ id: id, title: title, source: 'pwn-ai' }.merge(value)))
  end

  describe 'housekeeping inventory' do
    it 'keeps filesystem metadata and bytes unchanged during status and maintenance dry-run' do
      File.unlink(PWN::AI::Sessions.support_path(kind: :lease, session_id: id))
      snapshot = lambda do
        Dir.glob(File.join(@tmp, '**', '*'), File::FNM_DOTMATCH).sort.to_h do |entry|
          stat = File.lstat(entry)
          [entry, [stat.ino, stat.mode, stat.size, stat.mtime, stat.ctime, stat.file? ? Digest::SHA256.file(entry).hexdigest : nil]]
        end
      end
      before = snapshot.call
      described_class.status
      result = described_class.maintain(dry_run: true)
      expect(result[:dry_run]).to be(true)
      expect(snapshot.call).to eq(before)
    end

    it 'includes legacy migration backups as protected bounded inventory' do
      directory = File.join(Dir.home, '.pwn', 'backup', '20261025_120000')
      FileUtils.mkdir_p(directory)
      File.write(File.join(directory, 'custom.json'), 'only-copy')
      before = File.stat(directory)
      row = described_class.status[:categories].fetch('backups')
      expect(row).to include(files: 1, bytes: 9, unique_bytes: 9, incomplete: false,
                             policy_mode: 'protected_evidence_no_automatic_deletion')
      expect(row[:retention_days]).to be_nil
      expect(File.stat(directory).mtime).to eq(before.mtime)
      expect(described_class.prune_legacy_backups[:compacted]).to be_empty
    end

    it 'evicts real producer cache under budget pressure but not an active reader or unknown bytes' do
      described_class.install
      config = described_class.policy
      config['budget_bytes']['cache'] = 0
      File.write(File.join(Dir.home, '.pwn', 'maintenance', 'policy.json'), JSON.generate(config))
      binary = File.join(@tmp, 'binary')
      File.binwrite(binary, "binary\xFF".b)
      allow(PWN::RE::Ghidra).to receive(:analyze).and_return(stdout: '分析', exit: 0)
      expect(PWN::RE::Ghidra.decompile(bin: binary)[:stdout]).to eq('分析')
      expect(PWN::RE::Ghidra.decompile(bin: binary)[:cached]).to be(true)
      cache = File.join(Dir.home, '.pwn', 'cache', 'decompile', "#{Digest::SHA256.file(binary).hexdigest}.json")
      unknown = File.join(File.dirname(cache), 'unknown')
      File.write(unknown, 'keep')
      File.open("#{cache}.lease", 'r') do |lease|
        lease.flock(File::LOCK_SH)
        expect(described_class.clean_disposables(dry_run: false)[:deleted]).to be_empty
      end
      expect(described_class.clean_disposables(dry_run: false)[:deleted]).to eq([cache])
      expect(File.read(unknown)).to eq('keep')
    end

    it 'keeps the old cache intact when atomic replacement runs out of space' do
      cache = File.join(Dir.home, '.pwn', 'cache', 'failure')
      described_class.cache(path: cache, bytes: 'before')
      allow(File).to receive(:rename).and_call_original
      allow(File).to receive(:rename).with(anything, cache).and_raise(Errno::ENOSPC)
      expect { described_class.cache(path: cache, bytes: 'after') }.to raise_error(Errno::ENOSPC)
      expect(described_class.cache(path: cache)).to eq('before')
      expect(Dir.glob("#{cache}.*").reject { |name| name.end_with?('.lease') }).to be_empty
    end

    it 'rotates real ordinary logs and protects debug writers through request closure' do
      described_class.install
      log = File.join(Dir.home, '.pwn', 'logs', 'pwn.log')
      PWN::Log::Log.append(level: :info, msg: 'first', which_self: self)
      expect(File.read(log)).to include('first')
      File.open(log, 'a') { |file| file.write('x' * 1_024_000) }
      PWN::Log::Log.append(level: :info, msg: 'second', which_self: self)
      expect(File.read(log)).to include('second')
      expect(File.size(log)).to be < 1_024_000
      expect(Dir.glob("#{log}.*").reject { |name| name.end_with?('.lease') }.length).to eq(1)
      debug = File.join(Dir.home, '.pwn', 'logs', 'request.log')
      PWN::Log::Log.send(:open_debug_file!, path: debug)
      expect { described_class.register_disposable(path: debug, category: 'logs') }.to raise_error(IOError, /active/)
      PWN::Log::Log.send(:close_debug_file!)
      manifest = File.join(Dir.home, '.pwn', 'maintenance', 'disposable', "#{Digest::SHA256.hexdigest(debug)}.json")
      expect(File.file?(manifest)).to be(true)
    ensure
      PWN::Log::Log.send(:close_debug_file!)
    end

    it 'coalesces startup work without scanning and executes it once through the existing cron tick' do
      cron = File.join(Dir.home, '.pwn', 'cron')
      allow(PWN::AI::Cron).to receive(:cron_dir).and_return(cron)
      FileUtils.mkdir_p(cron)
      expect(described_class).not_to receive(:status)
      expect(described_class).not_to receive(:maintain)
      PWN::AI::Cron.install_defaults
      request = File.join(Dir.home, '.pwn', 'maintenance', 'background.json')
      bytes = File.binread(request)
      PWN::AI::Cron.install_defaults
      expect(File.binread(request)).to eq(bytes)
      allow(PWN::AI::Cron).to receive(:due_jobs).and_return({})
      job = PWN::AI::Cron.list.values.find { |entry| entry[:name] == 'session_cleanup' }
      expect(PWN::AI::Cron).to receive(:run).with(id: job[:id]).once.and_return(status: 'success', duration: 0)
      expect(PWN::AI::Cron.tick.length).to eq(1)
      expect(PWN::AI::Cron.tick).to be_empty
      expect(JSON.parse(File.read(request))['state']).to eq('completed')
    end

    it 'reports an interrupted broad transaction without losing the prepared ledger' do
      described_class.install
      allow(described_class).to receive(:maintenance_transaction).and_raise(Interrupt)
      expect { described_class.maintain(dry_run: false) }.to raise_error(Interrupt)
      ledger = Dir.glob(File.join(Dir.home, '.pwn', 'maintenance', 'runs', '*.json')).fetch(0)
      expect(JSON.parse(File.read(ledger))).to include('state' => 'interrupted', 'error' => 'Interrupt')
    end

    it 'serializes cache publication across real processes and threads' do
      cache = File.join(Dir.home, '.pwn', 'cache', 'concurrent')
      described_class.cache(path: cache, bytes: 'initial')
      workers = 2.times.map do |worker|
        fork do
          threads = 3.times.map do |thread|
            Thread.new { 8.times { |index| described_class.cache(path: cache, bytes: JSON.generate(worker: worker, thread: thread, index: index, text: '日本語')) } }
          end
          threads.each(&:value)
          exit! 0
        rescue StandardError
          exit! 1
        end
      end
      workers.each { |pid| expect(Process.wait2(pid).last.success?).to be(true) }
      body = described_class.cache(path: cache)
      expect(JSON.parse(body)['text']).to eq('日本語')
      manifest = File.join(Dir.home, '.pwn', 'maintenance', 'disposable', "#{Digest::SHA256.hexdigest(cache)}.json")
      expect(JSON.parse(File.read(manifest))['sha256']).to eq(Digest::SHA256.hexdigest(body))
    end

    it 'bounds evidence migration without dropping unmigrated rows or breaking readers' do
      other = '20200101_010204_abcdef12'
      PWN::AI::Sessions.create(id: other)
      [id, other].each { |sid| PWN::AI::Sessions.append(session_id: sid, role: 'user', content: '証拠') }
      file = PWN::AI::Agent::Learning::Learning::LEARNING_FILE
      File.write(file, [id, other].map { |sid| JSON.generate(session_id: sid, outcome: 'fixture') }.join("\n"))
      result = PWN::AI::Agent::Learning::Learning.migrate_evidence(dry_run: false, max_sessions: 1)
      expect(result[:migrated_rows]).to eq(1)
      rows = File.readlines(file).map { |line| JSON.parse(line) }
      expect(rows.length).to eq(2)
      expect(rows.count { |row| row['evidence_ref'] }).to eq(1)
      expect(PWN::AI::Sessions.load(session_id: other).last[:content]).to eq('証拠')
      expect(PWN::AI::Agent::Learning::Learning.migrate_evidence(dry_run: false, max_sessions: 1)[:migrated_rows]).to eq(1)
    end

    it 'honors session retention floors and cooperative cancellation before deletion' do
      allow(described_class).to receive(:legacy_owners).and_return([])
      described_class.install
      config = File.join(Dir.home, '.pwn', 'maintenance', 'policy.json')
      value = described_class.policy
      value['retention_days']['sessions'] = 1
      File.write(config, JSON.generate(value))
      expect(described_class.run(dry_run: false)[:deleted_ids]).to be_empty
      value['retention_days']['sessions'] = 0
      File.write(config, JSON.generate(value))
      control = double(stopping?: true)
      Thread.current[:pwn_steering_input] = control
      expect(described_class.run(dry_run: false)[:deleted_ids]).to be_empty
      expect(File.file?(path)).to be(true)
    ensure
      Thread.current[:pwn_steering_input] = nil
    end

    it 'leaves centralized recovery expiry to shared admission rather than quarantine pruning' do
      file = File.join(described_class.disposable_directory(category: 'tmp'), 'expired-backup')
      FileUtils.mkdir_p(File.dirname(file))
      File.write(file, 'disposable')
      described_class.register_disposable(path: file, category: 'tmp', expires_at: 0)
      result = described_class.clean_disposables(dry_run: false)
      backup = result[:records].first['backup']
      old = Time.now - (100 * 86_400)
      File.utime(old, old, result[:ledger])
      expect(described_class.prune_quarantine(dry_run: true)[:eligible]).to eq([])
      expect(described_class.prune_quarantine(dry_run: false)[:deleted]).to eq([])
      expect(File.read(backup)).to eq('disposable')
      expect(JSON.parse(File.read(result[:ledger]))['state']).to eq('committed')
    end

    it 'requires explicit continuation retirement and preserves an active association' do
      swarm = PWN::AI::Agent::Swarm
      root = File.join(Dir.home, '.pwn', 'swarm')
      stub_const('PWN::AI::Agent::Swarm::SWARM_ROOT', root)
      sid = swarm.create[:swarm_id]
      swarm.spawn(name: 'fixture', role: 'fixture', swarm_id: sid)
      map = File.join(root, sid, 'personas.json')
      File.write(map, JSON.generate('fixture' => id))
      lease = PWN::AI::Sessions.activate(session_id: id)
      expect { swarm.retire(name: 'fixture', swarm_id: sid, local: true, continuation: true) }.to raise_error(IOError, /active/)
      expect(JSON.parse(File.read(map))['fixture']).to eq(id)
      PWN::AI::Sessions.deactivate(lease: lease)
      lease = nil
      result = swarm.retire(name: 'fixture', swarm_id: sid, local: true, continuation: true)
      expect(result[:continuation]).to include(session_id: id, state: 'committed')
      expect(JSON.parse(File.read(map))).not_to have_key('fixture')
      expect(File.exist?(path)).to be(true)
      expect(swarm.send(:persona_session, swarm_id: sid, name: 'fixture')).not_to eq(id)
    ensure
      PWN::AI::Sessions.deactivate(lease: lease) if lease
    end

    it 'bounds applying session batches without hiding remaining candidates' do
      allow(described_class).to receive(:legacy_owners).and_return([])
      PWN::AI::Sessions.create(id: '20200101_010203_abcdef13')
      described_class.install
      config = File.join(Dir.home, '.pwn', 'maintenance', 'policy.json')
      File.write(config, JSON.generate(described_class.policy.merge('batch_size' => 1)))
      result = described_class.run(dry_run: false)
      expect(result[:deleted_ids].length).to eq(1)
      expect(result[:candidate_ids].length).to eq(2)
      expect(result[:skipped][:batch_limit]).to eq(1)
      expect(Dir.glob(File.join(PWN::AI::Sessions.sessions_dir, '*.jsonl')).length).to eq(1)
    end

    it 'preserves failed writes and exposes interrupted prepared records instead of declaring completion' do
      file = File.join(described_class.disposable_directory(category: 'tmp'), 'failure')
      FileUtils.mkdir_p(File.dirname(file))
      File.binwrite(file, "binary\xFF".b)
      described_class.register_disposable(path: file, category: 'tmp', expires_at: 0)
      allow(File).to receive(:unlink).and_call_original
      allow(File).to receive(:unlink).with(file).and_raise(Errno::EACCES)
      result = described_class.clean_disposables(dry_run: false)
      expect(result[:state]).to eq('interrupted')
      expect(File.binread(file)).to eq("binary\xFF".b)
      ledger = JSON.parse(File.binread(result[:ledger]))
      expect(ledger['records'].first['state']).to eq('prepared')
      expect(File.binread(ledger['records'].first['backup'])).to eq(File.binread(file))
    ensure
      allow(File).to receive(:unlink).and_call_original
    end

    it 'recovers exact disposable backups without overwriting changed destinations' do
      file = File.join(described_class.disposable_directory(category: 'tmp'), 'binary')
      FileUtils.mkdir_p(File.dirname(file))
      bytes = "café\xFF\x00".b
      File.binwrite(file, bytes)
      described_class.register_disposable(path: file, category: 'tmp', expires_at: 0)
      result = described_class.clean_disposables(dry_run: false)
      expect(described_class.recover(ledger: result[:ledger])[:restored]).to be_empty
      expect(File.exist?(file)).to be(false)
      expect(described_class.recover(ledger: result[:ledger], dry_run: false)[:restored]).to eq([file])
      expect(File.binread(file)).to eq(bytes)
      File.binwrite(file, 'later user edit')
      expect { described_class.recover(ledger: result[:ledger], dry_run: false) }.to raise_error(IOError, /existing/)
      expect(File.binread(file)).to eq('later user edit')
    end

    it 'serializes transcript compaction and append on a permanent writer inode' do
      lock_path = "#{path}.write.lock"
      writer = nil
      File.open(lock_path, 'a') do |lock|
        lock.flock(File::LOCK_EX)
        entered = Queue.new
        writer = Thread.new do
          entered << true
          PWN::AI::Sessions.append(session_id: id, role: 'assistant', content: 'retained append')
        end
        entered.pop
        expect(writer.join(0.05)).to be_nil
      end
      writer.join(2)
      expect(writer).not_to be_alive
      expect(PWN::AI::Sessions.load(session_id: id).last[:content]).to eq('retained append')
      inode = File.stat(lock_path).ino
      PWN::AI::Sessions.send(:compact_transcript!, path: path, assistant_content_max: 2)
      expect(File.stat(lock_path).ino).to eq(inode)
      expect(Dir.glob("#{path}.*.tmp")).to be_empty
    ensure
      writer&.join(2)
    end

    it 'dispatches maintenance status locally and shares routine cleanup with the cron entry point' do
      expect(PWN::Runtime::REPL).to receive(:pwn_ai_print_result).with(value: hash_including(operation: 'status'))
      expect(PWN::Runtime::REPL.pwn_ai_dispatch_slash!(request: '/maintenance status', raise_errors: true)).to be_truthy
      allow(described_class).to receive(:legacy_owners).and_return([])
      expect(described_class).to receive(:clean_disposables).with(dry_run: true).and_call_original
      expect(described_class.maintain(dry_run: true)[:storage]).to include(operation: 'routine')
    end

    it 'cleans only verified expired disposable bytes and preserves active, changed and unknown files' do
      root = File.join(Dir.home, '.pwn', 'cache')
      FileUtils.mkdir_p(root)
      paths = %w[expired active changed unknown].to_h { |name| [name, File.join(root, name)] }
      paths.each_value { |file| File.binwrite(file, "café\x00".b) }
      %w[expired active changed].each { |name| described_class.register_disposable(path: paths[name], category: 'cache', expires_at: Time.now.to_i - 1) }
      File.binwrite(paths['changed'], 'new data')
      File.open("#{paths['active']}.lease", 'a') do |lease|
        lease.flock(File::LOCK_SH)
        preview = described_class.clean_disposables(dry_run: true)
        expect(preview[:eligible]).to eq([paths['expired']])
        expect(File.exist?(paths['expired'])).to be(true)
        result = described_class.clean_disposables(dry_run: false)
        expect(result[:deleted]).to eq([paths['expired']])
        expect(File.exist?(paths['expired'])).to be(false)
        expect(JSON.parse(File.binread(result[:ledger]))['state']).to eq('committed')
      end
      %w[active changed unknown].each { |name| expect(File.file?(paths[name])).to be(true) }
    end

    it 'reports all storage categories read-only and preserves unknown files' do
      root = File.join(Dir.home, '.pwn')
      runtime = described_class.disposable_directory(category: 'tmp')
      FileUtils.mkdir_p(runtime)
      unknown = File.join(runtime, 'unknown.bin')
      File.binwrite(unknown, "\xFF\x00".b)
      before = Dir.glob(File.join(root, '**', '*'), File::FNM_DOTMATCH).sort
      status = described_class.status
      expect(status[:categories].keys).to match_array(%w[sessions learning artifacts state logs cache tmp maintenance backups])
      expect(status[:categories]['tmp']).to include(files: 1, bytes: 2)
      expect(Dir.glob(File.join(root, '**', '*'), File::FNM_DOTMATCH).sort).to eq(before)
      expect(File.binread(unknown)).to eq("\xFF\x00".b)
    end
  end
end

RSpec.describe PWN::AI::Sessions::Cleanup do
  include_context 'pwn tmp sandbox'

  let(:id) { '20200101_010203_abcdef12' }
  let(:title) { "pwn-ai session #{id}" }
  let(:path) { File.join(PWN::AI::Sessions.sessions_dir, "#{id}.jsonl") }
  let(:meta_path) { path.sub('.jsonl', '.meta.json') }

  before do
    allow(Dir).to receive(:home).and_return(File.join(@tmp, 'home'))
    FileUtils.mkdir_p(File.join(Dir.home, '.pwn'))
    stub_const('PWN::AI::Agent::Learning::Learning::LEARNING_FILE', File.join(Dir.home, '.pwn', 'learning.jsonl'))
    PWN::AI::Sessions.create(id: id)
  end

  def metadata(value)
    File.write(meta_path, JSON.generate({ id: id, title: title, source: 'pwn-ai' }.merge(value)))
  end

  describe 'reader-based historical retention' do
    it 'keeps incomplete provenance records and reusable swarm associations, including retired registry names' do
      allow(described_class).to receive(:legacy_owners).and_return([])
      root = File.join(Dir.home, '.pwn')
      swarm = PWN::AI::Agent::Swarm
      stub_const('PWN::AI::Agent::Swarm::SWARM_ROOT', File.join(root, 'swarm'))
      swarm_id = swarm.create[:swarm_id]
      swarm.spawn(name: 'fixture', role: 'fixture', swarm_id: swarm_id)
      mapping = File.join(root, 'swarm', swarm_id, 'personas.json')
      File.write(mapping, JSON.generate(fixture: id))
      swarm.retire(name: 'fixture', swarm_id: swarm_id, local: true)
      # Retire edits only agents.yml: persona_session still intentionally reuses
      # this mapping for an explicit persona or a later respawn. Age is not exit.
      stores = {
        'mistakes.json' => { incomplete: { sessions: [id] } },
        'memory.json' => { "reflect_#{id}_abcdef12" => { category: 'lesson' } },
        'extrospection.json' => { observations: [{ source: 'auto_extrospect', tags: ['drift', id] }] },
        'curriculum/log.jsonl' => { event: 'practice', data: [{ runs: [{ session_id: id }] }] }
      }
      stores.each do |name, row|
        FileUtils.mkdir_p(File.dirname(File.join(root, name)))
        File.write(File.join(root, name), JSON.generate(row))
      end
      expected = stores.keys.map { |name| File.join(root, name) } + [mapping]
      expect(PWN::AI::Sessions.dependency_index[:dependencies][id]).to match_array(expected)
      expect(described_class.run(dry_run: false)[:deleted_ids]).to be_empty
      expect(File.exist?(path)).to be(true)
      expect(swarm.send(:persona_session, swarm_id: swarm_id, name: 'fixture')).to eq(id)
    end

    it 'preserves reflection values, drift observations and practice results without retaining their provenance transcripts' do
      allow(described_class).to receive(:legacy_owners).and_return([])
      root = File.join(Dir.home, '.pwn')
      stub_const('PWN::AI::Memory::MEMORY_FILE', File.join(root, 'memory.json'))
      stub_const('PWN::AI::Agent::Extrospection::EXTRO_FILE', File.join(root, 'extrospection.json'))
      stub_const('PWN::AI::Agent::Learning::Curriculum::CURRICULUM_DIR', File.join(root, 'curriculum'))
      PWN::AI::Memory.remember(key: "reflect_#{id}_abcdef12", value: 'Use verified results café', category: :lesson, source: :reflect)
      PWN::AI::Agent::Extrospection.observe(source: 'auto_extrospect', category: :env, data: 'Host changed café', tags: ['drift', id])
      run = { session_id: id, prompt: 'fixture', final: nil, trace: nil, score: nil, verdict: 'unknown', training_score: nil }
      PWN::AI::Agent::Learning::Curriculum.send(:log, event: :practice, data: [{ signature: 'fixture', tool: 'shell', prompts: ['fixture'], resolved: false, runs: [run] }])
      stores = %w[memory.json extrospection.json curriculum/log.jsonl].to_h { |name| [File.join(root, name), File.binread(File.join(root, name))] }
      expect(PWN::AI::Sessions.dependency_index[:dependencies].fetch(id, [])).to be_empty
      expect(described_class.run(dry_run: false)[:deleted_ids]).to include(id)
      stores.each { |file, bytes| expect(File.binread(file)).to eq(bytes) }
      expect(PWN::AI::Memory.recall(query: "reflect_#{id}_abcdef12", include_session: false).values.first[:value]).to eq('Use verified results café')
      expect(PWN::AI::Agent::Extrospection.observations.first[:data]).to eq('Host changed café')
    end

    it 'removes transcripts without altering self-contained mistake history or its readers' do
      allow(described_class).to receive(:legacy_owners).and_return([])
      store = File.join(Dir.home, '.pwn', 'mistakes.json')
      stub_const('PWN::AI::Agent::Learning::Mistakes::MISTAKES_FILE', store)
      mistake = PWN::AI::Agent::Learning::Mistakes.record(tool: 'fixture', error: 'Unicode failure café', session_id: id)
      PWN::AI::Agent::Learning::Mistakes.record(tool: 'unrelated', error: 'unrelated retained failure', session_id: '20200101_010203_abcdef99')
      bytes = File.binread(store)
      expect(PWN::AI::Sessions.dependency_index[:dependencies].fetch(id, [])).not_to include(store)
      expect(PWN::AI::Sessions.protected_session_ids(hot_days: 0)).not_to include(id)
      expect(described_class.run(dry_run: false, current_session_id: id)[:deleted_ids]).to be_empty
      lease = PWN::AI::Sessions.activate(session_id: id)
      begin
        expect(described_class.run(dry_run: false)[:deleted_ids]).to be_empty
        expect(File.exist?(path)).to be(true)
      ensure
        PWN::AI::Sessions.deactivate(lease: lease)
      end
      result = described_class.run(dry_run: false)
      expect(result[:deleted_ids]).to include(id)
      expect(File.exist?(path)).to be(false)
      expect(File.binread(store)).to eq(bytes)
      expect(PWN::AI::Agent::Learning::Mistakes.for_tool(tool: 'fixture').first).to eq(mistake)
    end
  end

  describe 'offline storage layout' do
    it 'preserves externally anchored metadata and legacy trace paths rather than breaking evidence' do
      allow(described_class).to receive(:legacy_owners).and_return([])
      PWN::AI::Sessions::Trace.append(session_id: id, event: 'request', data: 'fixture')
      trace = File.join(PWN::AI::Sessions.sessions_dir, id, 'trace.jsonl')
      File.write(File.join(Dir.home, '.pwn', 'findings.jsonl'), JSON.generate(session_id: id, evidence_paths: [meta_path, trace]))
      result = described_class.reorganize(dry_run: false, writers_stopped: true)
      expect(File.file?(meta_path)).to be(true)
      expect(File.file?(trace)).to be(true)
      expect(result[:retained_support]).to include(meta_path, trace)
      expect(PWN::AI::Sessions::Trace.read(session_id: id).length).to eq(1)
    end

    it 'requires stopped writers and preserves transcripts, metadata and lock inode through migration' do
      allow(described_class).to receive(:legacy_owners).and_return([])
      lock_path = PWN::AI::Sessions.support_path(kind: :lease, session_id: id)
      inode = File.stat(lock_path).ino
      bytes = File.binread(path)
      lease = PWN::AI::Sessions.activate(session_id: id)
      expect { described_class.reorganize(dry_run: false, writers_stopped: true) }.to raise_error(IOError, /active/)
      PWN::AI::Sessions.deactivate(lease: lease)
      expect { described_class.reorganize(dry_run: false) }.to raise_error(ArgumentError, /stopped/)
      result = described_class.reorganize(dry_run: false, writers_stopped: true)
      expect(result[:state]).to eq('committed')
      expect(File.binread(path)).to eq(bytes)
      expect(File.stat(PWN::AI::Sessions.support_path(kind: :lease, session_id: id)).ino).to eq(inode)
      expect(File.exist?(meta_path)).to be(false)
      expect(PWN::AI::Sessions.metadata(session_id: id)[:title]).to eq(title)
      expect(PWN::AI::Sessions.dependency_index[:errors]).to be_empty
      lease = PWN::AI::Sessions.activate(session_id: id)
      expect { described_class.reorganize(dry_run: false, writers_stopped: true) }.to raise_error(IOError, /active/)
      PWN::AI::Sessions.deactivate(lease: lease)
      expect(described_class.run(dry_run: false)[:deleted_ids]).to eq([id])
    ensure
      PWN::AI::Sessions.deactivate(lease: lease)
    end
  end

  describe 'maintenance writer ownership' do
    it 'admits only one maintenance writer across default and approved entry points' do
      allow(described_class).to receive(:legacy_owners).and_return([])
      entered = Queue.new
      release = Queue.new
      allow(PWN::AI::Agent::Learning::Learning).to receive(:migrate_evidence).and_wrap_original do |method, **options|
        unless options[:dry_run]
          entered << true
          release.pop
        end
        method.call(**options)
      end
      worker = Thread.new { described_class.maintain }
      Timeout.timeout(2) { entered.pop }
      expect { described_class.run(dry_run: false, approved_candidates: {}) }.to raise_error(IOError, /maintenance already running/)
      read, write = IO.pipe
      child = fork do
        read.close
        begin
          described_class.run(dry_run: false, approved_candidates: {})
          write.write('unexpected writer')
        rescue IOError => e
          write.write(e.message)
        ensure
          write.close
          exit! 0
        end
      end
      write.close
      expect(Timeout.timeout(2) { read.read }).to include('maintenance already running')
      Process.wait(child)
      read.close
      expect(described_class.maintain(dry_run: true)[:dry_run]).to be(true)
      release << true
      expect(worker.join(5)).to eq(worker)
      expect(worker.value[:deleted_ids]).to eq([id])
    ensure
      release << true if release
      worker&.join(5)
    end

    it 'does not wait on a title provider and retains its active session lease' do
      allow(described_class).to receive(:legacy_owners).and_return([])
      PWN::AI::Sessions.append(session_id: id, role: 'user', content: 'Fixture title topic')
      other = PWN::AI::Sessions.create[:id]
      entered = Queue.new
      release = Queue.new
      allow(PWN::AI::Router).to receive(:summarize) do
        entered << true
        release.pop
        JSON.generate(title: 'Fixture topic summary', summary: 'Offline fixture summary')
      end
      worker = Thread.new { PWN::AI::Sessions.refresh_title(session_id: id) }
      Timeout.timeout(2) { entered.pop }
      result = Timeout.timeout(3) { described_class.maintain }
      expect(result[:deleted_ids]).to eq([other])
      expect(result[:records].find { |row| row[:id] == id }[:skip]).to eq(:active)
      release << true
      expect(worker.join(2)).to eq(worker)
      expect(PWN::AI::Sessions.title_status(session_id: id)[:is_summarized]).to be(true)
    ensure
      release << true if release
      worker&.join(2)
    end
  end
end

RSpec.describe PWN::AI::Sessions::Cleanup do
  include_context 'pwn tmp sandbox'

  let(:id) { '20200101_010203_abcdef12' }
  let(:title) { "pwn-ai session #{id}" }
  let(:path) { File.join(PWN::AI::Sessions.sessions_dir, "#{id}.jsonl") }
  let(:meta_path) { path.sub('.jsonl', '.meta.json') }

  before do
    allow(Dir).to receive(:home).and_return(File.join(@tmp, 'home'))
    FileUtils.mkdir_p(File.join(Dir.home, '.pwn'))
    stub_const('PWN::AI::Agent::Learning::Learning::LEARNING_FILE', File.join(Dir.home, '.pwn', 'learning.jsonl'))
    PWN::AI::Sessions.create(id: id)
  end

  def metadata(value)
    File.write(meta_path, JSON.generate({ id: id, title: title, source: 'pwn-ai' }.merge(value)))
  end

  it 'runs evidence preservation and deletion through the default maintenance path idempotently' do
    allow(described_class).to receive(:legacy_owners).and_return([])
    PWN::AI::Sessions.append(session_id: id, role: 'user', content: 'offline evidence fixture café')
    PWN::AI::Sessions.append(session_id: id, role: 'tool', content: 'verified tool observation 日本語')
    PWN::AI::Sessions.append(session_id: id, role: 'assistant', content: 'fixture final')
    mistakes = File.join(Dir.home, '.pwn', 'mistakes.json')
    stub_const('PWN::AI::Agent::Learning::Mistakes::MISTAKES_FILE', mistakes)
    PWN::AI::Agent::Learning::Mistakes.record(tool: 'fixture', error: 'fixture failure', session_id: id)
    mistake_bytes = File.binread(mistakes)
    File.write(PWN::AI::Agent::Learning::Learning::LEARNING_FILE, "#{JSON.generate(session_id: id, outcome: 'fixture')}\n")
    original = PWN::AI::Sessions.load(session_id: id)
    plan = described_class.maintain(dry_run: true)
    expect(plan[:evidence_migration][:migratable_sessions]).to eq(1)
    expect(File).to exist(path)
    result = described_class.maintain
    expect(result[:deleted_ids]).to eq([id])
    expect(PWN::AI::Sessions.load(session_id: id)).to eq(original)
    expect(File.binread(mistakes)).to eq(mistake_bytes)
    row = JSON.parse(File.read(PWN::AI::Agent::Learning::Learning::LEARNING_FILE), symbolize_names: true)
    expect(PWN::AI::Agent::Learning::Learning.evidence_complete?(row: row)).to be(true)
    evidence = File.join(Dir.home, '.pwn', 'learning', 'evidence', "#{row[:evidence_ref][:sha256]}.json")
    expect(Digest::SHA256.file(evidence).hexdigest).to eq(row[:evidence_ref][:sha256])
    binding = PWN::AI::Agent::Learning::Reward.prm_snapshot(session_id: id, request: 'offline evidence fixture café')[:binding]
    PWN::AI::Agent::Learning::Reward.send(:annotate_session, session_id: id, rewards: [1], binding: binding)
    expect(PWN::AI::Sessions.load(session_id: id).find { |entry| entry[:role] == 'tool' }[:step_reward]).to eq(1)
    expect(Digest::SHA256.file(evidence).hexdigest).to eq(row[:evidence_ref][:sha256])
    expect(PWN::AI::Sessions.catalog[:sessions]).to eq([])
    expect(described_class.maintain[:deleted_ids]).to eq([])
    expect(result[:maintenance_ledger]).to be_a(String)
    expect(JSON.parse(File.read(result[:maintenance_ledger]))['state']).to eq('committed')
  end

  it 'validates versioned request checkpoints as provenance rather than transcript dependencies' do
    runtime = PWN::AI::Agent::RequestRuntime.new(request: 'offline fixture', session_id: id, request_id: 'fixture-request')
    index = PWN::AI::Sessions.dependency_index
    expect(index[:errors]).to eq([])
    expect(index[:dependencies].fetch(id, [])).not_to include(runtime.checkpoint_path)
    expect(index[:provenance][id]).to eq([runtime.checkpoint_path])
    data = JSON.parse(File.read(runtime.checkpoint_path))
    data['version'] = 99
    File.write(runtime.checkpoint_path, JSON.generate(data))
    index = PWN::AI::Sessions.dependency_index
    expect(index[:errors]).to include(runtime.checkpoint_path)
    expect(index[:diagnostics].map { |row| row[:code] }).to include('Unsupported request checkpoint version')
  end

  it 'paginates visible retained sessions and reports global diagnostics only once' do
    ids = [id, '20200101_010203_abcdef13', '20200101_010203_abcdef14']
    ids.drop(1).each { |sid| PWN::AI::Sessions.create(id: sid) }
    File.write(File.join(Dir.home, '.pwn', 'learning.jsonl'), ids.map { |sid| JSON.generate(session_id: sid) }.join("\n"))
    File.write(File.join(Dir.home, '.pwn', 'memory.json'), '{')
    page = PWN::AI::Sessions.catalog(offset: 0, limit: 2)
    expect(page).to include(total: 3, has_more: true)
    expect(page[:sessions].length).to eq(2)
    expect(page[:sessions].flat_map(&:keys)).not_to include(:unresolved_dependency_stores, :dependency_errors)
    expect(page[:unresolved_dependency_stores].length).to eq(1)
    last = PWN::AI::Sessions.catalog(offset: 2, limit: 2)
    expect(last).to include(total: 3, has_more: false)
    expect((page[:sessions] + last[:sessions]).map { |row| row[:id] }).to match_array(ids)
  end

  it 'shares default command, seeded cron and legacy cron maintenance behavior' do
    allow(described_class).to receive(:legacy_owners).and_return([])
    PWN::AI::Sessions.append(session_id: id, role: 'user', content: 'retained café 日本語 🔒 fixture')
    File.write(PWN::AI::Agent::Learning::Learning::LEARNING_FILE, JSON.generate(session_id: id, task: 'résumé'))
    expect { PWN::Runtime::REPL.pwn_ai_run_sessions(args: ['cleanup']) }.to output(/deleted: 1/).to_stdout
    expect(File).not_to exist(path)
    expect(PWN::AI::Sessions.load(session_id: id)).not_to be_empty
    cron_id = PWN::AI::Sessions.create[:id]
    payload = PWN::AI::Cron::DEFAULT_JOBS.find { |job| job[:name] == 'session_cleanup' }[:ruby]
    PWN::AI::Cron.install_defaults
    expect(File.read(File.join(PWN::AI::Cron.cron_dir, 'session_cleanup.rb'))).to eq(File.read(File.expand_path('../../../lib/pwn/ai/sessions/cleanup.rb', __dir__)))
    coordinated = eval(payload) # rubocop:disable Security/Eval -- execute the exact bundled local job
    expect(coordinated.dig(:phases, :maintenance, :deleted_ids)).to eq([cron_id])
    expect(File).not_to exist(File.join(PWN::AI::Sessions.sessions_dir, "#{cron_id}.jsonl"))
    legacy_id = PWN::AI::Sessions.create[:id]
    expect(described_class.run(dry_run: false)[:deleted_ids]).to eq([legacy_id])
  end

  it 'does not migrate evidence or delete while legacy ownership is unresolved' do
    allow(described_class).to receive(:legacy_owners).and_return([{ pid: 123, reason: 'legacy_session_ownership_unknown' }])
    expect(PWN::AI::Agent::Learning::Learning).to receive(:migrate_evidence).with(hash_including(dry_run: true, max_sessions: 100)).and_call_original
    expect(described_class.maintain[:apply_blocked]).to be(true)
    expect(File).to exist(path)
  end

  %w[memory.json memory.archive.json mistakes.json].each do |store|
    it "remediates only the attributable invalid map entry in #{store}" do
      allow(described_class).to receive(:legacy_owners).and_return([])
      target = File.join(Dir.home, '.pwn', store)
      key = store == 'mistakes.json' ? 'bad' : "reflect_#{id}_abcdef12"
      invalid = store == 'mistakes.json' ? { sessions: [id, 123] } : 123
      valid = store == 'mistakes.json' ? { sessions: [], description: 'résumé 日本語 🔒' } : { value: 'keep résumé 日本語 🔒', category: 'fact' }
      File.write(target, JSON.generate(key => invalid, 'unrelated' => valid))
      expect(PWN::AI::Sessions.dependency_index[:session_errors].keys).to eq([id])
      expect(PWN::AI::Sessions.list.map { |row| row[:id] }).not_to include(id)
      lease = PWN::AI::Sessions.activate(session_id: id)
      expect(described_class.sweep(dry_run: false)[:deleted_ids]).to eq([])
      PWN::AI::Sessions.deactivate(lease: lease)
      result = described_class.sweep(dry_run: false)
      expect(result[:deleted_ids]).to eq([id])
      expect(JSON.parse(File.read(target))).to eq('unrelated' => JSON.parse(JSON.generate(valid)))
      removal = result[:dependency_removals].first
      expect(removal[:state]).to eq('committed')
      expect(JSON.parse(File.read(removal[:backup]))).to have_key(key)
    ensure
      PWN::AI::Sessions.deactivate(lease: lease)
    end
  end

  it 'rejects stale map approvals and never removes a refreshed entry' do
    allow(described_class).to receive(:legacy_owners).and_return([])
    target = File.join(Dir.home, '.pwn', 'memory.json')
    key = "reflect_#{id}_abcdef12"
    File.write(target, JSON.generate(key => 123))
    plan = described_class.sweep
    approvals = plan[:records].to_h { |row| [row[:id], row.slice(:files, :dependency_records)] }
    File.write(target, JSON.generate(key => { value: 'refreshed' }))
    expect(described_class.sweep(dry_run: false, approved_candidates: approvals)[:deleted_ids]).to eq([])
    expect(JSON.parse(File.read(target))[key]['value']).to eq('refreshed')
  end

  it 'protects a session while a cooperative writer can introduce a new dependency' do
    allow(described_class).to receive(:legacy_owners).and_return([])
    target = File.join(Dir.home, '.pwn', 'memory.json')
    PWN::AI::Memory.transaction(path: target) do
      expect(described_class.sweep(dry_run: false)[:deleted_ids]).to eq([])
      expect(File).to exist(path)
    end
  end

  it 'does not race a cooperating map writer' do
    allow(described_class).to receive(:legacy_owners).and_return([])
    target = File.join(Dir.home, '.pwn', 'memory.json')
    File.write(target, JSON.generate("reflect_#{id}_abcdef12" => 123))
    PWN::AI::Memory.transaction(path: target) do
      expect(described_class.sweep(dry_run: false)[:deleted_ids]).to eq([])
    end
    expect(described_class.sweep(dry_run: false)[:deleted_ids]).to eq([id])
  end

  it 'protects only a held session lease and releases it while the owner remains alive' do
    proc_root = File.join(@tmp, 'processes')
    FileUtils.mkdir_p(proc_root)
    other = PWN::AI::Sessions.create(id: '20200101_010203_abcdef13')[:id]
    ready_r, ready_w = IO.pipe
    stop_r, stop_w = IO.pipe
    pid = fork do
      $0 = 'pwn-ai'
      ready_r.close
      stop_w.close
      lease = PWN::AI::Sessions.activate(session_id: id)
      ready_w.puts('ready')
      stop_r.gets
      PWN::AI::Sessions.deactivate(lease: lease)
      ready_w.puts('released')
      stop_r.gets
      exit! 0
    end
    ready_w.close
    stop_r.close
    File.symlink("/proc/#{pid}", File.join(proc_root, pid.to_s))
    expect(ready_r.wait_readable(5)).not_to be_nil
    expect(ready_r.gets).to eq("ready\n")
    expect(described_class.legacy_owners(proc_root: proc_root)).to eq([])
    result = described_class.sweep(dry_run: false, proc_root: proc_root)
    expect(result[:deleted_ids]).to eq([other])
    expect(result[:records].find { |row| row[:id] == id }[:skip]).to eq(:active)
    stop_w.puts('release')
    expect(ready_r.gets).to eq("released\n")
    expect(described_class.sweep(dry_run: false, proc_root: proc_root)[:deleted_ids]).to eq([id])
  ensure
    stop_w&.close
    ready_r&.close
    Process.wait(pid) if pid
  end

  it 'recognizes inherited upgraded-worker descriptors without pinning unrelated sessions' do
    proc_root = File.join(@tmp, 'processes')
    FileUtils.mkdir_p(proc_root)
    ready_r, ready_w = IO.pipe
    stop_r, stop_w = IO.pipe
    lease = PWN::AI::Sessions.activate(session_id: id)
    pid = fork do
      $0 = 'pwn-ai'
      ready_r.close
      stop_w.close
      ready_w.puts('ready')
      stop_r.gets
      exit! 0
    end
    ready_w.close
    stop_r.close
    File.symlink("/proc/#{pid}", File.join(proc_root, pid.to_s))
    expect(ready_r.wait_readable(5)).not_to be_nil
    expect(ready_r.gets).to eq("ready\n")
    PWN::AI::Sessions.deactivate(lease: lease)
    expect(described_class.legacy_owners(proc_root: proc_root)).to eq([])
    expect(PWN::AI::Sessions.active?(session_id: id)).to be(true)
    other = PWN::AI::Sessions.create(id: '20200101_010203_abcdef13')[:id]
    expect(described_class.sweep(dry_run: false, proc_root: proc_root)[:deleted_ids]).to eq([other])
  ensure
    PWN::AI::Sessions.deactivate(lease: lease)
    stop_w&.close
    ready_r&.close
    Process.wait(pid) if pid
  end

  it 'releases a crashed owner without trusting stale contents or a reused PID' do
    ready_r, ready_w = IO.pipe
    stop_r, stop_w = IO.pipe
    pid = fork do
      ready_r.close
      stop_w.close
      lease = PWN::AI::Sessions.activate(session_id: id)
      ready_w.puts(lease.fileno)
      stop_r.gets
      exit! 19
    end
    ready_w.close
    stop_r.close
    expect(ready_r.wait_readable(5)).not_to be_nil
    expect(ready_r.gets).not_to be_nil
    expect(PWN::AI::Sessions.active?(session_id: id)).to be(true)
    stop_w.puts('crash without ensure')
    expect(Process.wait2(pid).last.exitstatus).to eq(19)
    pid = nil
    File.write(File.join(PWN::AI::Sessions.sessions_dir, ".#{id}.cleanup.lock"), JSON.generate(pid: Process.pid, start: 'wrong-start'))
    expect(PWN::AI::Sessions.active?(session_id: id)).to be(false)
    lease = PWN::AI::Sessions.activate(session_id: id)
    expect(PWN::AI::Sessions.active?(session_id: id)).to be(true)
  ensure
    PWN::AI::Sessions.deactivate(lease: lease)
    stop_w&.close
    ready_r&.close
    Process.wait(pid) if pid
  end

  it 'rejects activation during deletion and does not recreate a deleted session' do
    allow(described_class).to receive(:legacy_owners).and_return([])
    allow(described_class).to receive(:backup).and_wrap_original do |original, *args|
      expect { PWN::AI::Sessions.activate(session_id: id) }.to raise_error(IOError, /being removed/)
      child = fork do
        PWN::AI::Sessions.activate(session_id: id)
        exit! 1
      rescue IOError
        exit! 23
      end
      expect(Process.wait2(child).last.exitstatus).to eq(23)
      original.call(*args)
    end
    expect(described_class.sweep(dry_run: false)[:deleted_ids]).to eq([id])
    expect { PWN::AI::Sessions.activate(session_id: id) }.to raise_error(IOError, /not found/)
    expect { PWN::AI::Sessions.append(session_id: id, content: 'late writer') }.to raise_error(/not found/)
    expect(File).not_to exist(path)
  end

  it 'protects nested independent owners even from force deletion' do
    first = PWN::AI::Sessions.activate(session_id: id)
    second = PWN::AI::Sessions.activate(session_id: id)
    PWN::AI::Sessions.deactivate(lease: first)
    expect(PWN::AI::Sessions.active?(session_id: id)).to be(true)
    expect { PWN::AI::Sessions.delete(session_id: id, force: true) }.to raise_error(/active/)
    PWN::AI::Sessions.deactivate(lease: second)
    expect(PWN::AI::Sessions.active?(session_id: id)).to be(false)
  ensure
    PWN::AI::Sessions.deactivate(lease: first)
    PWN::AI::Sessions.deactivate(lease: second)
  end

  it 'holds an independent lease through nested Loop workers and exception unwinding' do
    worker = PWN::AI::Agent::Loop
    other = PWN::AI::Sessions.create(id: '20200101_010203_abcdef13')[:id]
    allow(worker).to receive(:run_turn) do |options|
      expect(PWN::AI::Sessions.active?(session_id: id)).to be(true)
      if options[:nested]
        expect(PWN::AI::Sessions.active?(session_id: other)).to be(true)
        raise IOError, 'worker fixture failure'
      end
      worker.run(session_id: other, request: 'child', nested: true)
    end
    expect { worker.run(session_id: id, request: 'parent') }.to raise_error(IOError, 'worker fixture failure')
    expect(PWN::AI::Sessions.active?(session_id: id)).to be(false)
    expect(PWN::AI::Sessions.active?(session_id: other)).to be(false)
  end

  it 'keeps self-play sessions leased through grading and releases after the trial' do
    seen = nil
    allow(PWN::AI::Agent::Loop).to receive(:run) do |options|
      seen = options[:session_id]
      expect(PWN::AI::Sessions.active?(session_id: seen)).to be(true)
      'fixture response'
    end
    allow(PWN::AI::Agent::Learning::Reward).to receive(:judge) do
      expect(PWN::AI::Sessions.active?(session_id: seen)).to be(true)
      { score: 0.5 }
    end
    PWN::AI::Agent::Learning::Curriculum.send(:self_play, prompt: 'fixture', tag: 'test')
    expect(seen).not_to be_nil
    expect(PWN::AI::Sessions.active?(session_id: seen)).to be(false)
  end
end

RSpec.describe PWN::AI::Sessions::Cleanup do
  include_context 'pwn tmp sandbox'

  let(:id) { '20200101_010203_abcdef12' }
  let(:title) { "pwn-ai session #{id}" }
  let(:path) { File.join(PWN::AI::Sessions.sessions_dir, "#{id}.jsonl") }
  let(:meta_path) { path.sub('.jsonl', '.meta.json') }

  before do
    allow(Dir).to receive(:home).and_return(File.join(@tmp, 'home'))
    FileUtils.mkdir_p(File.join(Dir.home, '.pwn'))
    stub_const('PWN::AI::Agent::Learning::Learning::LEARNING_FILE', File.join(Dir.home, '.pwn', 'learning.jsonl'))
    PWN::AI::Sessions.create(id: id)
  end

  def metadata(value)
    File.write(meta_path, JSON.generate({ id: id, title: title, source: 'pwn-ai' }.merge(value)))
  end

  it 'hides unretained sessions without attributing global store errors to them' do
    File.write(File.join(Dir.home, '.pwn', 'memory.json'), '{')
    expect(PWN::AI::Sessions.list).to eq([])
    row = PWN::AI::Sessions.list(include_hidden: true).find { |session| session[:id] == id }
    expect(row[:dependency_errors]).to eq([])
    expect(row).not_to have_key(:unresolved_dependency_stores)
    expect(PWN::AI::Sessions.catalog[:unresolved_dependency_stores]).to eq([File.join(Dir.home, '.pwn', 'memory.json')])
  end

  it 'attributes broken learning evidence to its owner and preserves mixed valid rows' do
    other = PWN::AI::Sessions.create(id: '20200101_010203_abcdef13')[:id]
    store = File.join(Dir.home, '.pwn', 'learning.jsonl')
    good = "#{JSON.generate(session_id: other, score: 1)}\n"
    File.write(store, "#{JSON.generate(session_id: id, evidence_ref: {})}\n#{good}")
    index = PWN::AI::Sessions.dependency_index
    expect(index[:errors]).to eq([])
    expect(index[:session_errors]).to eq(id => [store])
    expect(index[:dependencies]).to eq(other => [store])
    expect(PWN::AI::Sessions.list.map { |row| row[:id] }).to eq([other])
    allow(described_class).to receive(:legacy_owners).and_return([])
    result = described_class.sweep(dry_run: false)
    expect(result[:deleted_ids]).to eq([id])
    expect(File.binread(store)).to eq(good)
    expect(File).not_to exist(path)
    expect(result[:dependency_removals].map { |row| row[:path] }).to eq([store])
    expect(File.binread(result[:dependency_removals].first[:backup])).to include(id, other)
  end

  it 'uses a shared dependency snapshot for a dry-run inventory' do
    4.times { |index| PWN::AI::Sessions.create(id: "20200101_010203_abcdef2#{index}") }
    allow(described_class).to receive(:legacy_owners).and_return([])
    expect(PWN::AI::Sessions).to receive(:dependency_index).at_most(3).times.and_call_original
    expect(described_class.sweep[:candidate_ids].length).to eq(5)
  end

  it 'keeps active erroneous sessions physically intact but hidden' do
    store = File.join(Dir.home, '.pwn', 'learning.jsonl')
    bytes = JSON.generate(session_id: id, evidence_ref: {})
    File.write(store, bytes)
    lease = PWN::AI::Sessions.activate(session_id: id)
    allow(described_class).to receive(:legacy_owners).and_return([])
    expect(PWN::AI::Sessions.list).to eq([])
    result = described_class.sweep(dry_run: false)
    expect(result[:deleted_ids]).to eq([])
    expect(result[:skipped][:active]).to eq(1)
    expect(File.binread(store)).to eq(bytes)
    expect(File).to exist(path)
  ensure
    PWN::AI::Sessions.deactivate(lease: lease)
  end

  it 'preserves valid map entries while reporting attributable and unresolved remediation separately' do
    other = PWN::AI::Sessions.create(id: '20200101_010203_abcdef13')[:id]
    store = File.join(Dir.home, '.pwn', 'mistakes.json')
    bytes = JSON.generate(bad: { sessions: [id], verified_sessions: {} }, good: { sessions: [other] })
    File.write(store, bytes)
    index = PWN::AI::Sessions.dependency_index
    expect(index[:session_errors]).to eq(id => [store])
    expect(index[:dependencies]).to eq(other => [store])
    expect(PWN::AI::Sessions.list.map { |row| row[:id] }).to eq([other])
    allow(described_class).to receive(:legacy_owners).and_return([])
    result = described_class.sweep(dry_run: false)
    expect(result[:deleted_ids]).to eq([id])
    expect(JSON.parse(File.binread(store))).to eq('good' => { 'sessions' => [other] })
    expect(File.binread(result[:dependency_removals].first[:backup])).to eq(bytes)
  end

  it 'never guesses ownership for corrupt global bytes and keeps valid summaries visible' do
    metadata(title: 'Valid summary title', title_source: 'summary', summary: 'Conversation summary', summary_turns: 2)
    store = File.join(Dir.home, '.pwn', 'memory.json')
    File.write(store, '{')
    expect(PWN::AI::Sessions.list.map { |row| row[:id] }).to eq([id])
    expect(PWN::AI::Sessions.list.first[:dependency_errors]).to eq([])
    allow(described_class).to receive(:legacy_owners).and_return([])
    result = described_class.sweep(dry_run: false)
    expect(result[:unresolved_store_remediation]).to eq([store])
    expect(result[:deleted_ids]).to eq([])
    expect(File.read(store)).to eq('{')
  end

  it 'rechecks invalid evidence after backup and does not remove repaired records' do
    store = File.join(Dir.home, '.pwn', 'learning.jsonl')
    File.write(store, JSON.generate(session_id: id, evidence_ref: {}))
    repaired = JSON.generate(session_id: id, score: 1)
    allow(described_class).to receive(:legacy_owners).and_return([])
    allow(described_class).to receive(:backup).and_wrap_original do |original, *args|
      original.call(*args)
      File.write(store, repaired)
    end
    expect(described_class.sweep(dry_run: false)[:deleted_ids]).to eq([])
    expect(File.read(store)).to eq(repaired)
    expect(File).to exist(path)
  end

  it 'keeps referenced placeholders visible with the exact dependency paths' do
    allow(described_class).to receive(:legacy_owners).and_return([])
    dependency = File.join(Dir.home, '.pwn', 'jobs', '123456abcdef.json')
    FileUtils.mkdir_p(File.dirname(dependency))
    File.write(dependency, JSON.generate(session_id: id))
    expect(described_class.sweep(dry_run: false)[:deleted_ids]).to eq([])
    row = PWN::AI::Sessions.list.find { |session| session[:id] == id }
    expect(row[:dependencies]).to eq([dependency])
    expect(PWN::AI::Sessions.resolve(identifier: id)).to eq(id)
  end

  it 'pins engagement memory and embeddings by their real session-scoped paths' do
    memory = File.join(Dir.home, '.pwn', 'artifacts', id, 'engagement-memory.json')
    database = File.join(Dir.home, '.pwn', 'embeddings', "#{id}.db")
    [memory, database].each { |file| FileUtils.mkdir_p(File.dirname(file)) }
    File.write(memory, '{}')
    File.write(database, 'opaque database bytes')
    expect(PWN::AI::Sessions.list.find { |session| session[:id] == id }[:dependencies]).to match_array([memory, database])
  end

  it 'lists an explicit empty dependency array for unreferenced sessions' do
    expect(PWN::AI::Sessions.list(include_hidden: true).find { |session| session[:id] == id }[:dependencies]).to eq([])
  end

  it 'fails closed without reading through a symlinked artifact parent' do
    target = File.join(@tmp, 'private-fixture')
    FileUtils.mkdir_p(target)
    source = File.join(target, 'engagement-memory.json')
    File.write(source, '{}')
    root = File.join(Dir.home, '.pwn', 'artifacts')
    FileUtils.mkdir_p(root)
    File.symlink(target, File.join(root, id))
    expect(PWN::AI::Sessions.dependency_index[:errors]).not_to be_empty
    expect(described_class.sweep(dry_run: false)[:deleted_ids]).to eq([])
  end

  it 'fails closed for malformed run dependency stores' do
    dependency = File.join(Dir.home, '.pwn', 'runs', 'fixture', 'state.json')
    FileUtils.mkdir_p(File.dirname(dependency))
    File.write(dependency, '{')
    expect(described_class.sweep(dry_run: false)[:deleted_ids]).to eq([])
    expect(described_class.sweep[:skipped][:unknown_pins]).to eq(1)
  end

  it 'never treats a placeholder as a generated title despite summary markers' do
    metadata(title_source: 'summary', summary: 'A valid conversation summary', summary_turns: 2)
    expect(PWN::AI::Sessions.title_status(session_id: id)).to include(classification: :unnamed, is_summarized: false, title_reason: 'placeholder_not_summary')
    expect(PWN::AI::Sessions.list(include_hidden: true).find { |row| row[:id] == id }[:is_summarized]).to be(false)
  end

  it 'accepts an exact current placeholder with provisional non-summary metadata' do
    metadata(title_source: 'provisional')
    expect(described_class.classify(path: path, id: id)).to eq(:unnamed)
    ['pwn-ai', 'pwn-ai 2020-01-01 01:02'].each do |name|
      metadata(title: name, title_source: 'provisional')
      expect(described_class.classify(path: path, id: id)).to eq(:unnamed)
    end
  end

  it 'accepts default, empty and legacy timestamp titles without metadata' do
    File.unlink(meta_path)
    ['', 'pwn-ai', title, 'pwn-ai 2020-01-01 01:02'].each do |name|
      File.write(path, "#{JSON.generate(role: 'system', content: "Session started: #{name}")}\n")
      expect(described_class.classify(path: path, id: id)).to eq(:unnamed)
    end
  end

  it 'does not infer LLM provenance from arbitrary display titles' do
    ["#{title} notes", "notes #{title}", 'pwn-ai session 20200101_010203_abcdef13', 'pwn-ai work'].each do |name|
      metadata(title: name)
      expect(described_class.classify(path: path, id: id)).to eq(:unnamed)
    end
  end

  it 'requires complete summary provenance and rejects unknown metadata without calling it named' do
    [
      { title_source: 'summary' }, { title_source: 'custom' },
      { title_history: [{ title: title, title_source: 'summary' }] }
    ].each do |value|
      metadata(value)
      expect(described_class.classify(path: path, id: id)).to eq(:unknown)
    end
  end

  it 'does not treat provisional, manual, historical, persona or alias titles as summarized' do
    [
      { title: 'First request topic', title_source: 'provisional' },
      { title: 'pwn-ai', title_source: 'manual' },
      { title: 'One two three four five six seven', title_source: 'manual' },
      { title: 'Security analyst' }, { summary: 'Old summary without provenance', summary_turns: 2 },
      { title_aliases: ['Human name'] }, { title_history: ['Prior topic'] }
    ].each do |value|
      metadata(value)
      row = PWN::AI::Sessions.list(include_hidden: true).find { |session| session[:id] == id }
      expect(row).to include(is_summarized: false, classification: :unnamed)
      expect(described_class.classify(path: path, id: id)).to eq(row[:classification])
    end
    metadata(title_aliases: ['Human name'])
    expect(PWN::AI::Sessions.resolve(identifier: 'Human name')).to eq(id)
  end

  it 'recognizes provenance written by the real title worker without altering history' do
    PWN::AI::Sessions.append(session_id: id, role: 'user', content: 'Repair the console')
    history = File.binread(path)
    summary = 'Overall goals and outcomes. ' * 100
    allow(PWN::AI::Router).to receive(:summarize).with(hash_including(llm: true, session: true)).and_return(JSON.generate(title: 'One two three four five six seven eight', summary: summary))
    PWN::AI::Sessions.refresh_title(session_id: id)
    expect(described_class.classify(path: path, id: id)).to eq(:named)
    expect(PWN::AI::Sessions.list.first).to include(title: 'One two three four five six seven', title_source: 'summary', is_summarized: true)
    expect(PWN::AI::Sessions.metadata(session_id: id)[:summary]).to eq(summary)
    expect(File.binread(path)).to eq(history)
  end

  it 'names only a title carrying complete persisted LLM summary evidence' do
    metadata(title: 'One two three four five six seven', title_source: 'summary', summary: 'Overall conversation', summary_turns: 2)
    expect(described_class.classify(path: path, id: id)).to eq(:named)
    expect(PWN::AI::Sessions.list.first).to include(title_source: 'summary', is_summarized: true, title_reason: 'llm_summary')
    [nil, '', "\u2003", false].each do |summary|
      metadata(title_source: 'summary', summary: summary, summary_turns: 2)
      expect(described_class.classify(path: path, id: id)).to eq(:unknown)
    end
    [nil, 0, -1, '2', false].each do |cursor|
      metadata(title_source: 'summary', summary: 'Overall conversation', summary_turns: cursor)
      expect(described_class.classify(path: path, id: id)).to eq(:unknown)
    end
  end

  it 'retains malformed and ambiguous sidecars' do
    [[], { title: '' }, { id: 'other' }, { summary_turns: '0' }, { summary_turns: false }, { summary: false }, { future_field: true }, { title_aliases: nil }].each do |value|
      value.is_a?(Hash) ? metadata(value) : File.write(meta_path, JSON.generate(value))
      expect(described_class.classify(path: path, id: id)).to eq(:unknown)
    end
    File.write(meta_path, '{')
    expect(described_class.classify(path: path, id: id)).to eq(:unknown)
  end

  it 'retains malformed transcripts but never infers summary from embedded prior names' do
    File.write(path, "{\n")
    expect(described_class.classify(path: path, id: id)).to eq(:unknown)
    File.write(path, "#{JSON.generate(role: 'system', content: 'Session started: Named previously')}\n")
    expect(described_class.classify(path: path, id: id)).to eq(:unnamed)
  end

  it 'classifies known swarm producer metadata without inventing summary provenance' do
    metadata(source: 'pwn-ai-swarm', title: 'swarm:fixture persona:critic')
    expect(PWN::AI::Sessions.title_status(session_id: id)).to include(classification: :unnamed, title_reason: 'missing_summary_provenance')
    allow(described_class).to receive(:legacy_owners).and_return([])
    expect(described_class.sweep(dry_run: false)[:deleted_ids]).to eq([id])
  end

  it 'recognizes native scalar step rewards without accepting unknown reward shapes' do
    original = File.read(path)
    [-1, 0, 1].each do |reward|
      File.write(path, original + "#{JSON.generate(role: 'tool', content: '', step_reward: reward)}\n")
      expect(described_class.classify(path: path, id: id)).to eq(:unnamed)
    end
    ['1', { title: 'Named history' }, nil].each do |reward|
      File.write(path, original + "#{JSON.generate(role: 'tool', content: '', step_reward: reward)}\n")
      expect(described_class.classify(path: path, id: id)).to eq(:unknown)
    end
  end

  it 'retains transcript summary markers even with an automatic current title' do
    File.open(path, 'a') { |file| file.puts(JSON.generate(role: 'system', content: '', summary: 'previous summary')) }
    expect(described_class.classify(path: path, id: id)).to eq(:unknown)
  end

  it 'retains symlinks and noncanonical ids' do
    File.unlink(meta_path)
    File.symlink(path, meta_path)
    expect(described_class.classify(path: path, id: id)).to eq(:unknown)
    expect(described_class.classify(path: path, id: '../unsafe')).to eq(:unknown)
  end

  it 'dry-runs and applies only to temporary old unpinned fixtures through Sessions.delete' do
    old = Time.utc(2020)
    File.utime(old, old, path)
    allow(described_class).to receive(:legacy_owners).and_return([])
    dry = described_class.sweep
    expect(dry[:candidate_ids]).to include(id)
    expect(dry[:deleted_ids]).to eq([])
    expect(File).to exist(path)
    expect(PWN::AI::Sessions).to receive(:delete).with(session_id: id, current_session_id: nil, force: true, cleanup_lock: an_instance_of(File), deletion_progress: an_instance_of(Proc)).and_call_original
    expect(described_class.sweep(dry_run: false)[:deleted_ids]).to eq([id])
    expect(File).not_to exist(path)
    expect(File).not_to exist(meta_path)
  end

  it 'archives and removes hot placeholders without deleting current sessions' do
    allow(described_class).to receive(:legacy_owners).and_return([])
    original = File.binread(path)
    expect(described_class.sweep(dry_run: false, current_session_id: id)[:deleted_ids]).to eq([])
    dry = described_class.sweep
    expect(dry[:candidate_ids]).to eq([id])
    expect(Dir.glob(File.join(Dir.home, '.pwn', 'session_cleanup_archive', '**', '*.jsonl'))).to eq([])
    result = described_class.sweep(dry_run: false)
    expect(result[:deleted_ids]).to eq([id])
    archived = File.join(result[:archive_dir], "#{id}.jsonl")
    expect(File.binread(archived)).to eq(original)
    expect(File.stat(archived).mode & 0o777).to eq(0o600)
    expect(File.stat(result[:archive_dir]).mode & 0o777).to eq(0o700)
    expect(PWN::AI::Sessions.list.map { |row| row[:id] }).not_to include(id)
  end
end

RSpec.describe PWN::AI::Sessions::Cleanup do
  include_context 'pwn tmp sandbox'

  let(:id) { '20200101_010203_abcdef12' }
  let(:path) { File.join(PWN::AI::Sessions.sessions_dir, "#{id}.jsonl") }
  let(:meta_path) { path.sub('.jsonl', '.meta.json') }

  before do
    allow(Dir).to receive(:home).and_return(File.join(@tmp, 'home'))
    FileUtils.mkdir_p(File.join(Dir.home, '.pwn'))
    stub_const('PWN::AI::Agent::Learning::Learning::LEARNING_FILE', File.join(Dir.home, '.pwn', 'learning.jsonl'))
    PWN::AI::Sessions.create(id: id)
  end

  it 'retains current/referenced sessions and defers active processes' do
    allow(described_class).to receive(:legacy_owners).and_return([])
    old = Time.utc(2020)
    File.utime(old, old, path)
    expect(described_class.sweep(dry_run: false, current_session_id: id)[:deleted_ids]).to eq([])
    allow(described_class).to receive(:legacy_owners).and_return([{ pid: 123, reason: 'legacy_session_ownership_unknown' }])
    result = described_class.sweep(dry_run: false)
    expect(result[:skipped][:unknown_legacy_ownership]).to eq(1)
    expect(File).to exist(path)
    allow(described_class).to receive(:legacy_owners).and_return([])
    File.write(File.join(Dir.home, '.pwn', 'learning.jsonl'), JSON.generate(session_id: id))
    expect(described_class.sweep(dry_run: false)[:skipped][:referenced]).to eq(1)
  end

  it 'ignores shell payload mentions while retaining actual PWN executable processes' do
    proc_root = File.join(@tmp, 'proc')
    process_dir = File.join(proc_root, (Process.pid + 1).to_s)
    FileUtils.mkdir_p(process_dir)
    exe = File.join(process_dir, 'exe')
    cmdline = File.join(process_dir, 'cmdline')
    File.symlink('/bin/bash', exe)
    File.binwrite(cmdline, ['/bin/bash', '-c', 'cd /opt/pwn && ruby helper.rb'].join("\0"))
    expect(described_class.legacy_owners(proc_root: proc_root)).to eq([])
    File.unlink(exe)
    File.symlink('/usr/bin/ruby', exe)
    File.binwrite(cmdline, ['ruby', '-I', '/opt/pwn', 'helper.rb'].join("\0"))
    expect(described_class.legacy_owners(proc_root: proc_root)).to eq([])
    File.binwrite(cmdline, ['ruby', '-e', 'puts "pwn"'].join("\0"))
    expect(described_class.legacy_owners(proc_root: proc_root)).to eq([])
    [
      ['ruby', '/usr/local/bin/pwn'],
      ['ruby', '-I', '/opt/pwn/lib', '/usr/local/bin/pwn-ai'],
      ['ruby /usr/local/rvm/gems/ruby-4.0.6@pwn/bin/pwn'],
      ['/usr/local/bin/pwn-ai']
    ].each do |argv|
      File.binwrite(cmdline, argv.join("\0"))
      expect(described_class.legacy_owners(proc_root: proc_root)).not_to be_empty
    end
  end

  it 'does not require exe access for unrelated non-Ruby processes' do
    proc_root = File.join(@tmp, 'proc')
    process_dir = File.join(proc_root, (Process.pid + 1).to_s)
    FileUtils.mkdir_p(process_dir)
    File.binwrite(File.join(process_dir, 'cmdline'), "chromium\0--type=renderer\0")
    allow(File).to receive(:readlink).with(File.join(process_dir, 'exe')).and_raise(Errno::EACCES)
    expect(described_class.legacy_owners(proc_root: proc_root)).to eq([])
  end

  it 'fails closed on unknown pin stores and unavailable process inventories' do
    File.write(File.join(Dir.home, '.pwn', 'memory.json'), '{')
    expect(described_class.sweep(dry_run: false)[:skipped][:unknown_pins]).to eq(1)
    expect(described_class.legacy_owners(proc_root: File.join(@tmp, 'absent'))).not_to be_empty
    expect(File).to exist(path)
  end

  it 'honors real learning gold and mistake references, and rejects corrupt stores' do
    old = Time.utc(2020)
    File.utime(old, old, path)
    allow(described_class).to receive(:legacy_owners).and_return([])
    learning = File.join(Dir.home, '.pwn', 'learning.jsonl')
    mistakes = File.join(Dir.home, '.pwn', 'mistakes.json')
    File.write(learning, "#{JSON.generate(session_id: id, success: true, score: 1)}\n")
    expect(described_class.sweep(dry_run: false)[:skipped][:referenced]).to eq(1)
    File.unlink(learning)
    File.write(mistakes, JSON.generate(issue: { sessions: [id], resolved: false }))
    expect(described_class.sweep(dry_run: false)[:skipped][:referenced]).to eq(1)
    File.write(mistakes, '{')
    expect(described_class.sweep(dry_run: false)[:skipped][:unknown_pins]).to eq(1)
    expect(File).to exist(path)
  end

  it 'retains non-gold learning, old resolved mistakes and durable memory references' do
    old = Time.utc(2020)
    File.utime(old, old, path)
    allow(described_class).to receive(:legacy_owners).and_return([])
    root = File.join(Dir.home, '.pwn')
    {
      'learning.jsonl' => "#{JSON.generate(session_id: id, success: false, score: 0)}\n",
      'mistakes.json' => JSON.generate(issue: { sessions: [id], resolved: true, last_seen: old.iso8601 }),
      'memory.json' => JSON.generate("reflect_#{id}_1234abcd" => { value: 'lesson', source: 'reflect' })
    }.each do |name, data|
      file = File.join(root, name)
      File.write(file, data)
      expect(described_class.sweep(dry_run: false)[:skipped][:referenced]).to eq(1)
      expect(File).to exist(path)
      File.unlink(file)
    end
    File.write(File.join(root, 'memory.json'), '{')
    expect(described_class.sweep(dry_run: false)[:skipped][:unknown_pins]).to eq(1)
    expect(File).to exist(path)
  end

  it 'reclassifies under locks and keeps concurrent titles' do
    old = Time.utc(2020)
    File.utime(old, old, path)
    allow(described_class).to receive(:legacy_owners).and_return([])
    calls = 0
    allow(described_class).to receive(:classify).and_wrap_original do |original, *args|
      calls += 1
      File.write(meta_path, JSON.generate(title: 'Concurrent human title')) if calls == 2
      original.call(*args)
    end
    expect(described_class.sweep(dry_run: false)[:skipped][:changed]).to eq(1)
    expect(File).to exist(path)
  end

  it 'refuses deletion when content changes after the verified backup' do
    allow(described_class).to receive(:legacy_owners).and_return([])
    allow(described_class).to receive(:backup).and_wrap_original do |original, *args|
      original.call(*args)
      File.open(path, 'a') { |file| file.puts(JSON.generate(role: 'user', content: 'concurrent append')) }
    end
    result = described_class.sweep(dry_run: false)
    expect(result[:deleted_ids]).to eq([])
    expect(result[:skipped][:changed]).to eq(1)
    expect(File).to exist(path)
  end

  it 'refuses deletion on an archive failure or newly created evidence reference' do
    allow(described_class).to receive(:legacy_owners).and_return([])
    allow(described_class).to receive(:backup).and_raise(IOError)
    expect(described_class.sweep(dry_run: false)[:deleted_ids]).to eq([])
    expect(File).to exist(path)
    allow(described_class).to receive(:backup).and_wrap_original do |original, *args|
      original.call(*args)
      File.write(File.join(Dir.home, '.pwn', 'learning.jsonl'), JSON.generate(session_id: id))
    end
    expect(described_class.sweep(dry_run: false)[:skipped][:changed]).to eq(1)
    expect(File).to exist(path)
  end

  it 'deletes an unreferenced unnamed fixture despite listing mentions, keeping actual evidence visible' do
    allow(described_class).to receive(:legacy_owners).and_return([])
    kept = '20200101_010203_abcdef13'
    PWN::AI::Sessions.create(id: kept)
    observer = PWN::AI::Sessions.create(id: '20200101_010203_abcdef14', title: 'Named observer')
    File.write(observer[:path].sub('.jsonl', '.meta.json'), JSON.generate(title: 'Named observer', title_source: 'summary', summary: 'Observed conversation', summary_turns: 2))
    File.open(observer[:path], 'a') do |file|
      25.times { file.puts(JSON.generate(role: 'tool', content: JSON.generate(PWN::AI::Sessions.list))) }
    end
    dependency = File.join(Dir.home, '.pwn', 'learning.jsonl')
    File.write(dependency, JSON.generate(session_id: kept, details: "A prose mention of #{id}"))
    dry = described_class.sweep
    expect(dry[:candidate_ids]).to eq([id])
    expect(dry[:deleted_ids]).to eq([])
    expect(described_class.sweep(dry_run: false)[:deleted_ids]).to eq([id])
    rows = PWN::AI::Sessions.list
    expect(rows.map { |row| row[:id] }).to contain_exactly(kept, '20200101_010203_abcdef14')
    expect(rows.find { |row| row[:id] == kept }[:dependencies]).to eq([dependency])
    expect(Dir.glob(File.join(Dir.home, '.pwn', 'session_cleanup_archive', '**', "#{kept}.jsonl"))).to eq([])
  end

  it 'never puts transcript bodies into its dry run ledger' do
    allow(described_class).to receive(:legacy_owners).and_return([])
    File.open(path, 'a') { |file| file.puts(JSON.generate(role: 'user', content: 'private body sentinel')) }
    result = described_class.sweep
    expect(JSON.generate(result)).not_to include('private body sentinel')
    expect(result[:records].first[:files]["#{id}.jsonl"][:sha256]).to eq(Digest::SHA256.file(path).hexdigest)
  end

  it 'retains a transcript whose advisory lock is already held' do
    old = Time.utc(2020)
    File.utime(old, old, path)
    allow(described_class).to receive(:legacy_owners).and_return([])
    File.open(path) do |file|
      file.flock(File::LOCK_EX)
      expect(described_class.sweep(dry_run: false)[:skipped][:locked]).to eq(1)
    end
    expect(File).to exist(path)
  end
end
