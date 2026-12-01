# Plugin degradation and fallbacks

Each `PreflightChecker` health line links here. CI asserts every plugin in
`PLUGIN_DEPS` has an anchor and that documented fallbacks still exist.

## pwn-re-radare2

Required: `r2`. Fallback: `objdump` / `PWN::RE::REDB` binutils path.

## pwn-re-gdb

Required: `gdb`. Fallback: `PWN::RE::Debugger` still exposes `cyclic` helpers.

## pwn-scan-nuclei

Required: `nuclei`. Fallback: `TransparentBrowser` + `pwn_eval`.

## pwn-recon-httpx

Required: `httpx`. Fallback: `TransparentBrowser` + `NmapIt.scan`.

## pwn-scan-sqlmap

Required: `sqlmap`. Fallback: `pwn_eval` HTTP clients.

## pwn-re-frida

Required: `frida`. Fallback: `Debugger` + `REDB`.

## pwn-fuzz-aflplusplus

Required: `afl-fuzz`. Fallback: `PWN::Fuzz::Fuzz.triage` on an existing crash dir.

## pwn-re-volatility

Required: `vol`. Fallback: `pwn_eval` + strings/REDB.

## pwn-scan-nmapit

Required: `nmap`. Fallback: `Packet.tcp_connect_scan`.

## pwn-exploit-metasploit

Required: `msfconsole`. Fallback: `exploitdev`, `pwn_eval`, `PWN::Exploit::Handler`.

## pwn-scan-burpsuite

Required: `burpsuite`. Fallback: `TransparentBrowser`, `nuclei`, `httpx`, `PWN::HTTP::MitmProxy`.

## pwn-scan-zaproxy

Required: `zaproxy`. Fallback: `nuclei`, `httpx`, `TransparentBrowser`, `PWN::HTTP::MitmProxy`.

## pwn-net-packet

Required: `CAP_NET_RAW` **or** the capability broker helper. Install the helper
from [Capability-Broker-Sandbox](Capability-Broker-Sandbox.md) using its dedicated
service capability boundary. Do not setcap the Ruby interpreter or Ruby script
(Linux ignores script file capabilities). Fallback: `Packet.tcp_connect_scan` /
`PWN::Net::Sock`.

## pwn-sbom-k8s

Required: `trivy` and docker.sock. Fallback: `sbom_scan` / `pwn_eval`.

## pwn-sast-semgrep

Required: `semgrep`. Fallback: `sast` tools / `pwn_eval`.

## pwn-exploit-exploitdb

Required: `searchsploit`. Fallback: `intel_lookup`.

## pwn-recon-recon

Required: `subfinder`, `httpx`. Fallback: `NmapIt.scan` + `Corpus.get`.

## pwn-auth-yubikey

Required: none. `required_bins` is empty. Preflight probes HIDAPI and PC/SC
through `available?` and reports `FIDO native transport` or
`PC/SC native transport` when a library is missing. It never opens a device,
requests a PIN, or performs a challenge. An `ok` library probe does not
establish device availability, provisioning, or authorization.
Hardware-backed vault operations require the selected YubiKey and its existing
HMAC-SHA1 OTP slot; missing devices, denied touch, or authentication failures
raise without falling back to a disk master key or software MFA. Restore device
access before retrying. Dispatch blocks the handler when vault expansion fails;
if output redaction fails after execution, it withholds the result and reports
that the handler executed, so verify its effects before retrying.

## pwn-exploit-credentialattack

Required: `hydra`, `john`, `hashcat`. Fallback: `pwn_eval` + `Corpus`.
