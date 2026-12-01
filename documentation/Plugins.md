# Capability modules

The old `PWN::Plugins` barrel is gone, and so are the `PWN::WWW::*` catalog
names for sites that are not browser drivers. Each module now lives in the
namespace that matches what it does: 24 capability namespaces autoload 118
modules (plus the `GDBMi` alias). Source is `lib/pwn/<namespace>/*.rb`.
`PWN::AI::Sandbox` is the pwn-ai worker. Disposable no-network execution is
`PWN::Isolate::Cleanroom`. Sample detonation is `PWN::Isolate::Detonate`.

There is no compatibility alias for the old constants. `PWN::Plugins::NmapIt`
raises `NameError`; call `PWN::Scan::NmapIt`. Stored cron payloads that still
name the relocated `PWN::WWW`, `PWN::Scan`, `PWN::DB`, `PWN::FFI` and
`PWN::AI::Agent` task constants below are rewritten by `pwn setup --migrate --fix`
(schema 16), and `~/.pwn/skills/pwn_*` module skills are regenerated for the
current names.

| Old name | Current name |
|---|---|
| `PWN::Plugins::<Module>` | the namespace row below that owns `<Module>` |
| `PWN::WWW::Google` · `Bing` · `Duckduckgo` · `Torch` · `Checkip` · `WaybackMachine` | `PWN::Recon::*` |
| `PWN::WWW::HackerOne` · `BugCrowd` · `Synack` · `AppCobaltIO` | `PWN::Bounty::*` |
| `PWN::WWW::GitHub` | `PWN::SCM::Github` |
| `PWN::Plugins::OCR` · `PDFParse` · `ScannableCodes` | `PWN::Doc::*` |
| `PWN::Scan::BlackDuckBinaryAnalysis` · `SBOM` · `K8s` | `PWN::SBOM::*` |
| `PWN::Scan::Semgrep` | `PWN::SAST::Semgrep` |
| `PWN::DB::JSONPathify` | `PWN::Runtime::JSONPath` |
| `PWN::FFI::Capstone` · `Keystone` | `PWN::RE::*` |
| `PWN::FFI::Volk` · `Liquid` · `FFTW` · `DSPNative` · `RTLSdr` · `HackRF` · `AdalmPluto` · `SoapySDR` | `PWN::Hardware::SDR::*` |
| `PWN::FFI::Stdio` | `PWN::Runtime::Stdio` |
| `PWN::AI::Agent::{TransparentBrowser,BurpSuite,HackerOne,Assembly,GQRX,SAST,BTC,VulnGen}` | `PWN::AI::Agent::Tasks::*` |
| `PWN::Env` · `PWN::Config.default_env` / `refresh_env` | `PWN::Config::Env` · `PWN::Config::Mgmt.default_env` / `refresh_env` |

```ruby
PWN::Scan.constants.sort
PWN::Scan::BurpSuite.help
ls PWN::Scan::NmapIt
show-source PWN::Fuzz::Fuzz.http
```

## Namespaces

| Namespace | Modules |
|---|---|
| `PWN::RE` | Assembly, BinaryAnalysis, BinaryParser, BinWorkspace, Capstone, Debugger, Emulator, ExploitDev, Frida, GDB, GDBMI (alias GDBMi), Ghidra, GhidraHeadless, Keystone, ProcessTube, Radare2, REDB, ROP, Volatility, XXD |
| `PWN::Fuzz` | AFLplusplus, Corpus, Fuzz |
| `PWN::Exploit` | BeEF, CredentialAttack, ExploitDB, Handler, Metasploit |
| `PWN::Isolate` | Cleanroom, Detonate |
| `PWN::Scan` | BurpSuite, NessusCloud, NexposeVulnScan, NmapIt, Nuclei, OpenVAS, Sqlmap, Zaproxy |
| `PWN::SBOM` | BlackDuckBinaryAnalysis, K8s, SBOM |
| `PWN::Recon` | Bing, Checkip, Duckduckgo, Google, Httpx, Hunter, IPInfo, Recon, Shodan, Torch, WaybackMachine |
| `PWN::HTTP` | MitmProxy, OpenAPI, Spider, TransparentBrowser, URIScheme |
| `PWN::Net` | Packet, Sock, Tor |
| `PWN::Auth` | BasicAuth, OAuth2, Prompt, YubiKey |
| `PWN::DB` | DAOLDAP, DAOMongo, DAOPostgres, DAOSQLite3 |
| `PWN::Doc` | OCR, PDFParse, ScannableCodes |
| `PWN::PII` | CreditCard, EIN, SSN, VIN |
| `PWN::Hardware` | Android, BusPirate, MSR206, SDR (GQRX, FlipperZero, RFIDler, SonMicroRFID, FrequencyAllocation, Decoder::*, native backends), Serial |
| `PWN::Comms` | BareSIP, IRC, MailAgent, SlackClient, Voice |
| `PWN::Triage` | DefectDojo, Findings, JiraDataCenter |
| `PWN::Bounty` | AppCobaltIO, BugCrowd, HackerOne (REST API and browser navigation), Synack |
| `PWN::SCM` | Git, Github (REST and browser login) |
| `PWN::VM` | Vsphere |
| `PWN::CICD` | Jenkins |
| `PWN::Cloud` | AWS (85 service wrappers, see [AWS](AWS.md)), Azure, GCP (GoogleWorkspace) |
| `PWN::Queue` | RabbitMQ |
| `PWN::Runtime` | ArtifactRegistry, Char, DetectOS, Driver, FileFu, Fingerprint, Jobs, JSONPath, MethodCatalog, MonkeyPatch, PreflightChecker, PS, REPL, Stdio, ThreadPool |
| `PWN::Log` | Log, PWNLogger, TTYSpinner |

`GDBMi` is an alias of `GDBMI`. Kafka and Redis are not in this tree. `PWN::AI`,
`PWN::SAST` (49 rules), `PWN::WWW` (11 browser drivers), `PWN::Config`, `PWN::Vault`,
`PWN::Reports`, `PWN::Banner`, `PWN::Setup` and `PWN::FFI` have their own pages and
are not counted above.

![Plugin ecosystem](diagrams/plugin-ecosystem.svg)

## By category

### Web / Proxy / Browser
| Module | Purpose | Doc |
|---|---|---|
| **`BurpSuite`** ⭐ | Headless + REST control of Burp Pro; active/passive scan | [BurpSuite](BurpSuite.md) |
| `Zaproxy` | OWASP ZAP (fallback) | - |
| **`TransparentBrowser`** | Watir/Chrome headless or visible; devtools; proxy-aware | [Transparent-Browser](Transparent-Browser.md) |
| `Spider` | Recursive crawler | - |
| `OpenAPI` | Swagger/OpenAPI parse + fuzz targets | - |
| `URIScheme` | URI helpers | - |

### Network
| Module | Purpose | Doc |
|---|---|---|
| **`NmapIt`** | Nmap wrapper + XML parse | [NmapIt](NmapIt.md) |
| `Sock` | Raw TCP/UDP client; banner grab | - |
| `Packet` | Craft/sniff L2/L3 (PacketFu) | - |
| `Tor` | Start/rotate Tor for egress | - |
| `IPInfo` | Geo/ASN lookup | - |

### Exploitation
| Module | Purpose | Doc |
|---|---|---|
| **`Metasploit`** | msfrpcd client; run modules; sessions | [Metasploit](Metasploit.md) |
| **`Fuzz`** | Mutation/generation fuzzer | [Fuzzing](Fuzzing.md) |
| `BeEF` | Browser Exploitation Framework hooks | - |
| `Assembly` | asm ↔ opcodes (multi-arch, keystone/capstone) | - |

### OSINT / Recon
| Module | Purpose |
|---|---|
| `Shodan` | host/search/GraphQL introspection |
| `Hunter` | email discovery |
| `Github` | code/secret search; REST and browser login (`PWN::SCM::Github`) |
| `HackerOne` | Hacker API plus browser session (`PWN::Bounty::HackerOne`, see [Bounty](Bounty.md)) |

### Data Access / Parsing
| Module | Purpose |
|---|---|
| `DAOLDAP` · `DAOMongo` · `DAOPostgres` · `DAOSQLite3` | DB clients |
| `JSONPath` | JSONPath query (`PWN::Runtime::JSONPath`) |
| `PDFParse` · `OCR` | document extraction |
| `ScannableCodes` | QR/barcode gen/read |

### Auth / Secrets
| Module | Purpose |
|---|---|
| `OAuth2` · `BasicAuth` · `Prompt` | credential flows |
| `PWN::Vault` | Local encrypted configuration and engagement loot helpers; not a HashiCorp Vault client |
| [`YubiKey`](YubiKey.md) | Native Ruby HID/PC/SC operations, HMAC-backed vaults and OATH codes |

### Hardware / Physical
| Module | Purpose | Doc |
|---|---|---|
| `Serial` · `BusPirate` | UART/SPI/I²C | [Hardware](Hardware.md) |
| `MSR206` | magstripe reader/writer | [Hardware](Hardware.md) |
| `Android` | adb push/pull/shell/screencap | [Hardware](Hardware.md) |
| `BareSIP` · `Voice` | VoIP war-dialing / TTS (`PWN::Comms`) | [Hardware](Hardware.md) |

### CI / DevOps / Vuln-Mgmt
| Module | Purpose |
|---|---|
| `Jenkins` | jobs/views/plugins/users |
| `Git` | repo helpers |
| `vSphere` | VMware inventory |
| `DefectDojo` | import/reimport findings |
| `BlackDuckBinaryAnalysis` | SBOM + CVE match |
| `NessusCloud` · `NexposeVulnScan` · `OpenVAS` | commercial/OSS scanners |
| `JiraDataCenter` | ticket findings |

### Comms
| Module | Purpose |
|---|---|
| `MailAgent` | SMTP send, including the absorbed mail builder |
| `SlackClient` · `IRC` | chat/notify |
| `RabbitMQ` | AMQP |

### Utility
`FileFu` · `ThreadPool` · `Log` · `PWNLogger` · `Char` · `XXD` · `DetectOS` ·
`CreditCard` · `SSN` · `EIN` · `VIN` · `PS` · `MonkeyPatch` · `REPL` · `TTYSpinner`

## Full alphabetical list

Every autoloaded constant of the 24 namespaces above (118 modules plus the
`GDBMi` alias), plus `GoogleWorkspace` under `PWN::Cloud::GCP`:

`AFLplusplus Android AppCobaltIO ArtifactRegistry Assembly AWS Azure BareSIP BasicAuth BeEF BinaryAnalysis BinaryParser Bing BinWorkspace BlackDuckBinaryAnalysis BugCrowd BurpSuite BusPirate Capstone Char Checkip Cleanroom Corpus CredentialAttack CreditCard DAOLDAP DAOMongo DAOPostgres DAOSQLite3 Debugger DefectDojo DetectOS Detonate Driver Duckduckgo EIN Emulator ExploitDB ExploitDev FileFu Findings Fingerprint Frida Fuzz GCP GDB GDBMI GDBMi Ghidra GhidraHeadless Git Github Google GoogleWorkspace HackerOne Handler Httpx Hunter IPInfo IRC Jenkins JiraDataCenter Jobs JSONPath K8s Keystone Log MailAgent Metasploit MethodCatalog MitmProxy MonkeyPatch MSR206 NessusCloud NexposeVulnScan NmapIt Nuclei OAuth2 OCR OpenAPI OpenVAS Packet PDFParse PreflightChecker ProcessTube Prompt PS PWNLogger RabbitMQ Radare2 Recon REDB REPL ROP SBOM ScannableCodes SDR Serial Shodan SlackClient Sock Spider Sqlmap SSN Stdio Synack ThreadPool Tor Torch TransparentBrowser TTYSpinner URIScheme VIN Voice Volatility Vsphere WaybackMachine XXD YubiKey Zaproxy`

[← Home](Home.md) · [Diagrams](Diagrams.md)
