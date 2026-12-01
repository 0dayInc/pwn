# `PWN::WWW` - Site-Specific Browser Automations

11 modules remain here. Each is a scripted [`TransparentBrowser`](Transparent-Browser.md)
session against a real site. Source: `lib/pwn/www/*.rb`.

Bug-bounty site navigation lives in [`PWN::Bounty`](Bounty.md). Search and
OSINT clients live in `PWN::Recon`. GitHub browser login and the REST client
live together in `PWN::SCM::Github`.

## Modules

| Category | Modules |
|---|---|
| **Social** | `Twitter` · `Facebook` · `Linkedin` · `Youtube` · `Pandora` |
| **Finance / work** | `CoinbasePro` · `Paypal` · `TradingView` · `Uber` · `Upwork` |
| **Paste** | `Pastebin` |

## Pattern

```ruby
b = PWN::WWW::Pastebin.open(browser_type: :headless,
                            proxy: 'http://127.0.0.1:8080')
PWN::WWW::Pastebin.close(browser_obj: b)
PWN::HTTP::TransparentBrowser.close(browser_obj: b)
```

GitHub is no longer a `WWW` module:

```ruby
b = PWN::SCM::Github.open(browser_type: :headless,
                          proxy: 'http://127.0.0.1:8080')
PWN::SCM::Github.login(
  browser_obj: b,
  username: '...',
  password: '...',
  mfa: '123456'
)
PWN::SCM::Github.logout(browser_obj: b)
PWN::HTTP::TransparentBrowser.close(browser_obj: b)
```

`PWN::SCM::Github.login` takes `username`, `password`, and an MFA token
(`mfa:` or `mfa_token:`). Pass the token string to stay non-interactive, or
set `mfa: true` to prompt. The browser stays on the post-auth GitHub session
when the method returns. Public REST entry points on the same module are
`api`, `gh`, `open_fix_pr`, `workflow_runs`, `workflow_run_jobs`, `job_log` and
`download_all_gists`; they read the PAT from `scm.github.personal_access_token`.
`open` is the browser session, not a pull request.

Because traffic goes through TransparentBrowser, you can point `proxy:` at
[BurpSuite](BurpSuite.md) and passively capture every request the automation
makes.

[← Home](Home.md) · [Bounty](Bounty.md) · [Transparent Browser](Transparent-Browser.md)
