// SPDX-License-Identifier: MIT
#include <gtest/gtest.h>

#include "toggle/openfeature_provider.hpp"
#include "toggle/testing/mock_client.hpp"

using namespace toggle;

TEST(OpenFeatureProviderTest, ResolvesAllTypesFromMockClient) {
  auto mock = std::make_shared<toggle::testing::InMemoryMockClient>();
  mock->SetGlobalBool("of.bool", true, "v_true");
  mock->SetGlobalString("of.str", "hello", "v_str");
  mock->SetGlobalInt64("of.int", 42, "v_int");
  mock->SetGlobalDouble("of.dbl", 3.5, "v_dbl");
  mock->SetGlobalJson("of.obj", nlohmann::json{{"k", "v"}}, "v_obj");

  OpenFeatureProvider provider(mock);
  EXPECT_EQ(provider.GetMetadata().name, "toggle-cpp-desktop-provider");

  const auto b = provider.ResolveBoolean("of.bool", false);
  EXPECT_TRUE(b.value);
  EXPECT_EQ(b.variant, "v_true");
  EXPECT_TRUE(b.error_code.empty());

  EXPECT_EQ(provider.ResolveString("of.str", "").value, "hello");
  EXPECT_EQ(provider.ResolveInteger("of.int", 0).value, 42);
  EXPECT_DOUBLE_EQ(provider.ResolveDouble("of.dbl", 0.0).value, 3.5);
  EXPECT_EQ(provider.ResolveObject("of.obj", nlohmann::json::object()).value["k"], "v");

  const auto missing = provider.ResolveBoolean("of.missing", false);
  EXPECT_FALSE(missing.value);
  EXPECT_EQ(missing.error_code, "FLAG_NOT_FOUND");
}

TEST(OpenFeatureProviderTest, NullClientReturnsProviderNotReady) {
  OpenFeatureProvider provider(static_cast<const IToggleClient*>(nullptr));
  const auto res = provider.ResolveBoolean("any.flag", true);
  EXPECT_TRUE(res.value);
  EXPECT_EQ(res.error_code, "PROVIDER_NOT_READY");
}
