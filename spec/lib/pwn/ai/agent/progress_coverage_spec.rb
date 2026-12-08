# frozen_string_literal: true

require 'spec_helper'
require 'json'

# Regression for mission 97c7c849: the request made "100% test coverage" a
# hard requirement, the model fetched the application's swagger.json eight
# times and later wrote "## Deliverable — verified", yet nothing on the host
# compared the published surface with what was requested. The ledger now
# harvests the surface from the document the target served and counts the
# method+path pairs this request sent against it.
RSpec.describe PWN::AI::Agent::Progress, 'coverage of the published surface' do
  include_context 'pwn tmp sandbox'

  let(:ok) { JSON.generate(success: true, result: { stdout: 'ok', exit: 0 }) }
  let(:swagger) do
    JSON.generate(
      openapi: '3.0.1',
      paths: {
        '/api/Auth/Login' => { post: { tags: ['Auth'], responses: { '200' => {} } } },
        '/api/Auth/Register' => { post: { responses: { '200' => {} } } },
        '/api/User/GetUser' => { get: { parameters: [{ name: 'id', in: 'query', schema: { type: 'string', pattern: '^/x$' } }] } },
        '/api/User/{id}' => { get: {}, put: {}, delete: {} },
        '/api/Transaction/GetTransactions' => { get: {} }
      },
      components: { schemas: { Login: { properties: { path: { description: 'not a path key: "/ignored"' } } } } }
    )
  end

  def shell(command, stdout: 'ok')
    described_class.note!(name: 'shell', args: { command: command }, result: JSON.generate(success: true, result: { stdout: stdout, exit: 0 }))
  end

  before do
    described_class.reset!
    described_class.begin!(request: 'Exhaustively analyze the application at http://127.0.0.1 for vulnerabilities. 100% test coverage is a hard requirement. Store the PDF in /tmp/out/report.pdf')
  end

  after { described_class.reset! }

  it 'is nil until a call brings back the surface, then counts every published method+path pair against what was requested' do
    shell('curl -s http://127.0.0.1:80/api/Auth/Login -d \'{"userName":"a@lab.test"}\'')
    expect(described_class.coverage).to be_nil

    shell('curl -s http://127.0.0.1/swagger/v1/swagger.json', stdout: swagger)
    map = described_class.coverage
    expect(map).to include(base: 'http://127.0.0.1', total: 7, covered: 1, from: 'http://127.0.0.1/swagger/v1/swagger.json')
    expect(map[:missing]).to eq(['DELETE /api/User/{id}', 'GET /api/Transaction/GetTransactions', 'GET /api/User/GetUser', 'GET /api/User/{id}', 'POST /api/Auth/Register', 'PUT /api/User/{id}'])
    expect(described_class.current[:surface]['http://127.0.0.1'].keys).not_to include('/ignored', '^/x$')

    shell("curl -s 'http://127.0.0.1/api/User/GetUser?id=7'; curl -s -X DELETE http://127.0.0.1/api/User/7; curl -s -I http://127.0.0.1/api/Transaction/GetTransactions")
    described_class.note!(name: 'pwn_eval', args: { code: "require 'net/http'\nreq = Net::HTTP::Put.new('/api/User/9')\nNet::HTTP.start('127.0.0.1') { |h| h.request(req) }\nputs Net::HTTP.get(URI('http://127.0.0.1/api/User/9'))" }, result: ok)
    shell("python3 -c \"import requests; requests.post('http://127.0.0.1/api/Auth/Register', json={'email':'b@lab.test'})\"")
    map = described_class.coverage
    # HEAD is a request of its own: GET /api/Transaction/GetTransactions stays untested; the PUT inside Ruby code counts only with its URL.
    expect(map[:missing]).to eq(['GET /api/Transaction/GetTransactions', 'PUT /api/User/{id}'])
    expect(map[:covered]).to eq(5)
  end

  it 'reads a quoted path list (grep over the document) as a surface without methods and a template as one path segment' do
    shell(%q(grep -oE '"/api/[^"]*"' /tmp/out/swagger.json | sort -u), stdout: %("/api/Auth/Login"\n"/api/User/{id}"\n"/api/User/GetUser"\n))
    expect(described_class.coverage).to include(total: 3, covered: 0, missing: ['/api/Auth/Login', '/api/User/GetUser', '/api/User/{id}'])
    shell('curl -s http://127.0.0.1/api/user/42/')
    expect(described_class.coverage[:missing]).to eq(['/api/Auth/Login', '/api/User/GetUser'])
  end

  it 'ignores paths quoted by the evidence stores, markup attributes, static assets and fewer than three stray quoted paths' do
    described_class.note!(name: 'finding_record', args: { op: 'record', title: 'x' }, result: JSON.generate(success: true, result: { paths: { '/api/a' => {}, '/api/b' => {}, '/api/c' => {} } }))
    shell('cat notes.txt', stdout: 'see "/api/a" and "/api/b"')
    shell('curl -s http://127.0.0.1/', stdout: %(<link href="/css/site.css"><script src="/js/main.js"></script><a href="/Login">x</a><a href="/Register">y</a><a href="/api/docs">z</a>))
    shell(%q(grep -oE '"/[^"]*"' home.html | sort -u), stdout: %("//code.jquery.com/ui/jquery-ui.css"\n"/css/site.css"\n"/js/main.js"\n"/favicon.ico"\n"/Login"\n"/Register"\n))
    expect(described_class.coverage).to be_nil
  end

  it 'makes coverage a checklist clause of a request that demands it, lists the untested pairs in the block and points the next step at them' do
    shell('curl -s http://127.0.0.1/swagger/v1/swagger.json', stdout: swagger)
    6.times { |i| shell("curl -s http://127.0.0.1/api/User/GetUser?id=#{i}") }
    described_class.note!(name: 'finding_record', args: { op: 'record', title: 'IDOR', claimed_severity: 'high' }, result: JSON.generate(success: true, result: { id: 'f1', claimed_severity: 'high' }))
    items = described_class.checklist
    expect(items).to include(label: 'surface covered: 1 of 7 (6 untested)', done: false)
    expect(described_class.complete?).to be(false)

    block = described_class.block
    expect(block).to include('- surface (7 method+path pairs from /swagger/v1/swagger.json): 1 probed, 6 untested: DELETE /api/User/{id} GET /api/Transaction/GetTransactions')
    expect(block).to include('- next: 6 of the 7 published method+path pairs were never requested: DELETE /api/User/{id}, GET /api/Transaction/GetTransactions')
    expect(block).to include('probe them before writing /tmp/out/report.pdf')
    expect(block.bytesize).to be <= described_class::MAX_BYTES

    shell("for m in GET PUT DELETE; do curl -s -X $m http://127.0.0.1/api/User/1; done; curl -s http://127.0.0.1/api/Transaction/GetTransactions; curl -s -X POST http://127.0.0.1/api/Auth/Register -d '{}'; curl -s -d '{}' http://127.0.0.1/api/Auth/Login")
    expect(described_class.coverage).to include(covered: 7, missing: [])
    expect(described_class.checklist).to include(label: 'surface covered: 7 of 7 (0 untested)', done: true)
    expect(described_class.block).to include('7 probed, all of them')
  end

  it 'keeps coverage out of the checklist when the request never asked for it' do
    described_class.reset!
    described_class.begin!(request: 'Look for IDOR in http://127.0.0.1 and write /tmp/out/report.pdf')
    shell('curl -s http://127.0.0.1/swagger/v1/swagger.json', stdout: swagger)
    expect(described_class.coverage).to include(total: 7)
    expect(described_class.checklist.map { |item| item[:label] }).not_to include(a_string_starting_with('surface covered'))
    expect(described_class.block).to include('- surface (7 method+path pairs')
  end
end
