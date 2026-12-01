# frozen_string_literal: true

# Browser wrappers keyed by their public site name. The modules live beside the
# sites they serve (bounty, recon, scm, www), so specs that exercise the shared
# open/login/close contract resolve them here instead of through one namespace.
module PWNBrowserWrappers
  NAMES = {
    AppCobaltIO: 'PWN::Bounty::AppCobaltIO',
    Bing: 'PWN::Recon::Bing',
    BugCrowd: 'PWN::Bounty::BugCrowd',
    Checkip: 'PWN::Recon::Checkip',
    CoinbasePro: 'PWN::WWW::CoinbasePro',
    Duckduckgo: 'PWN::Recon::Duckduckgo',
    Facebook: 'PWN::WWW::Facebook',
    GitHub: 'PWN::SCM::Github',
    Google: 'PWN::Recon::Google',
    HackerOne: 'PWN::Bounty::HackerOne',
    Linkedin: 'PWN::WWW::Linkedin',
    Pandora: 'PWN::WWW::Pandora',
    Pastebin: 'PWN::WWW::Pastebin',
    Paypal: 'PWN::WWW::Paypal',
    Synack: 'PWN::Bounty::Synack',
    Torch: 'PWN::Recon::Torch',
    TradingView: 'PWN::WWW::TradingView',
    Twitter: 'PWN::WWW::Twitter',
    Uber: 'PWN::WWW::Uber',
    Upwork: 'PWN::WWW::Upwork',
    WaybackMachine: 'PWN::Recon::WaybackMachine',
    Youtube: 'PWN::WWW::Youtube'
  }.freeze

  # HackerOne also exposes the Hacker API, so its browser session methods carry a prefix.
  BROWSER_METHODS = { HackerOne: { login: :browser_login, logout: :browser_logout } }.freeze

  def self.fetch(name)
    Object.const_get(NAMES.fetch(name.to_sym))
  end

  def self.method_for(name, method)
    BROWSER_METHODS.dig(name.to_sym, method.to_sym) || method.to_sym
  end
end
