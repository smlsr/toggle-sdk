// SPDX-License-Identifier: MIT
#include <cstdlib>
#include <iostream>
#include <string>

#include "toggle/client.hpp"
#include "toggle/openfeature_provider.hpp"
#include "toggle/version.hpp"

namespace {

std::string EnvOr(const char* name, const std::string& fallback) {
  const char* val = std::getenv(name);
  return (val && *val != '\0') ? std::string(val) : fallback;
}

}  // namespace

int main() {
  std::cout << "Toggle C++ Desktop Demo · SDK Version: " << toggle::Version() << "\n";

  toggle::ToggleDesktopConfig cfg;
  cfg.endpoint = EnvOr("TOGGLE_ENDPOINT", "disabled");
  cfg.client_key = EnvOr("TOGGLE_CLIENT_KEY", "");
  cfg.service_name = "cpp-desktop-demo";
  cfg.device_attributes = {
      {"appVersion", "1.0.0"},
      {"os", "desktop"},
      {"releaseChannel", "stable"},
  };
  cfg.watcher_enabled = true;

  auto created = toggle::ToggleDesktopClient::Create(cfg);
  if (!created.Ok()) {
    std::cerr << "Failed to initialize ToggleDesktopClient: " << created.error_message << "\n";
    return 1;
  }
  auto& client = *created.value;

  auto sub = client.SubscribeAnyFlagChanged([](const toggle::FlagChangeEvent& ev) {
    std::cout << "[flag-change] key=" << ev.key
              << " exists=" << (ev.exists_now ? "true" : "false")
              << " variant=" << ev.new_variant
              << " reason=" << ev.reason << "\n";
  });

  // 1. Pre-login global flags (100% in RAM; zero disk writes).
  const auto pre_rc = client.RefreshSync();
  std::cout << "Pre-login refresh status=" << toggle::ErrorCodeToString(pre_rc)
            << " state=" << toggle::StateToString(client.GetState())
            << " flags_loaded=" << client.CurrentSnapshot().size() << "\n";

  const std::string probe_flag = EnvOr("TOGGLE_PROBE_FLAG", "desktop.login.sso_enabled");
  auto global_details = client.EvaluateBoolDetails(probe_flag, false);
  std::cout << "Pre-login flag '" << probe_flag << "'="
            << (global_details.value ? "true" : "false")
            << " reason=" << global_details.reason << "\n";

  // 2. Optional post-login identity transition (Mode A OIDC JWT or Mode B Signed Context Token).
  const std::string ctx_token = EnvOr("TOGGLE_CONTEXT_TOKEN", "");
  const std::string oidc_jwt = EnvOr("TOGGLE_OIDC_JWT", "");
  if (!ctx_token.empty()) {
    auto rc = client.SetAuthenticatedIdentityAndRefresh(
        toggle::AuthIdentity::FromSignedContextToken(toggle::SecureString(ctx_token)));
    std::cout << "Mode B login refresh status=" << toggle::ErrorCodeToString(rc)
              << " flags_loaded=" << client.CurrentSnapshot().size() << "\n";
  } else if (!oidc_jwt.empty()) {
    auto rc = client.SetAuthenticatedIdentityAndRefresh(
        toggle::AuthIdentity::FromOidcBearer(toggle::SecureString(oidc_jwt)));
    std::cout << "Mode A login refresh status=" << toggle::ErrorCodeToString(rc)
              << " flags_loaded=" << client.CurrentSnapshot().size() << "\n";
  }

  // OpenFeature provider adapter example.
  toggle::OpenFeatureProvider provider(&client);
  const std::string auth_flag = EnvOr("TOGGLE_AUTH_FLAG", "desktop.supervisor.live_assist");
  auto of_res = provider.ResolveBoolean(auth_flag, false);
  std::cout << "OpenFeature '" << auth_flag << "'=" << (of_res.value ? "true" : "false")
            << " variant=" << of_res.variant << " reason=" << of_res.reason << "\n";

  // 3. Logout: immediately drops authenticated flags and wipes token RAM.
  if (client.IsAuthenticated()) {
    client.ClearIdentity(/*revoke_remotely=*/true);
    std::cout << "Post-logout authenticated=" << (client.IsAuthenticated() ? "true" : "false")
              << " flags_loaded=" << client.CurrentSnapshot().size() << "\n";
  }

  client.Stop();
  return 0;
}
