# `PWN::Bounty` - Bug-Bounty Tooling

Programme navigation that used to live under `PWN::WWW` now lives here.
Source: `lib/pwn/bounty/*.rb`.

| Module | Purpose |
|---|---|
| `PWN::Bounty::HackerOne` | One module for both surfaces. Hacker API (credentials from `bounty.hackerone.{username,api_key}` or `HACKERONE_USERNAME` / `HACKERONE_API_KEY`): `login`, `api`, `get_programs`, `get_program`, `get_structured_scopes`, `get_scope_exclusions`, `get_weaknesses`, `get_hacktivity`, `get_me_reports`, `get_report`, `create_report`, report intents, `get_balance` / `get_earnings` / `get_payouts`, `logout`. Browser session: `browser_login`, `browser_logout`, `browser_hacktivity`. Shared by both: `open`, `close`, `get_bounty_programs`, `get_scope_details`, `save_burp_target_config_file` |
| `PWN::Bounty::BugCrowd` | Bugcrowd programme navigation |
| `PWN::Bounty::Synack` | Synack programme navigation |
| `PWN::Bounty::AppCobaltIO` | Cobalt programme navigation |

Pairs naturally with [`PWN::Scan::BurpSuite`](BurpSuite.md) when the browser
session should be captured. `bin/pwn_web_cache_deception -l` lists every module
across `PWN::WWW`, `PWN::Bounty`, `PWN::Recon` and `PWN::SCM` that exposes the
`open` / `login` / `logout` / `close` browser-authentication contract, and `-m`
selects one as the authentication adapter.

```ruby
PWN::Bounty::HackerOne.help
PWN::Bounty::BugCrowd.help
```

[← Home](Home.md) · [WWW](WWW.md)
