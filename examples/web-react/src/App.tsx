// SPDX-License-Identifier: MIT
import React from "react";
import {
  ToggleProvider,
  ToggleWebClient,
  assertNever,
  useBigSegmentsStatus,
  useBooleanFlag,
  useNumberFlag,
  useObjectFlag,
  useStringFlag,
  useToggleVersion,
  type BigSegmentsStatus,
} from "@ttec/toggle-web";
import { ToggleBrandIcon } from "./ToggleBrandIcon.js";

export interface SLAConfig extends Record<string, unknown> {
  tier: string;
  maxLatencyMs: number;
  primaryAccentHex: string;
}

const DEFAULT_SLA: SLAConfig = {
  tier: "standard",
  maxLatencyMs: 1200,
  primaryAccentHex: "#4F46E5",
};

type ComposerVariant = "classic-composer" | "copilot-inline" | "copilot-dock";

function parseComposerVariant(raw: string): ComposerVariant {
  if (raw === "copilot-inline" || raw === "copilot-dock") {
    return raw;
  }
  return "classic-composer";
}

function renderComposerVariant(variant: ComposerVariant): string {
  switch (variant) {
    case "classic-composer":
      return "Classic Reply Composer";
    case "copilot-inline":
      return "AI Copilot Inline Assist (Variant A)";
    case "copilot-dock":
      return "AI Copilot Side Dock (Variant B)";
    default:
      return assertNever(variant);
  }
}

function formatBigSegmentsBadge(status: BigSegmentsStatus | undefined): string {
  if (!status) {
    return "No Big Segment metadata";
  }
  switch (status) {
    case "HEALTHY":
      return "Big Segments: HEALTHY";
    case "BIG_SEGMENT_STALE":
      return "Big Segments: STALE (Fail-Closed)";
    case "STORE_ERROR":
      return "Big Segments: STORE ERROR";
    case "NOT_CONFIGURED":
      return "Big Segments: NOT CONFIGURED";
    default:
      return assertNever(status);
  }
}

/** Main dashboard showcasing all 4 typed hooks, A/B variants, VIP Big-Segment UI, SSE updates, and 5-component version footer. */
export function FlagDemoDashboard(): React.JSX.Element {
  const vipFlag = useBooleanFlag("HOS-4101", false);
  const aiModelFlag = useStringFlag("HOS-4102", "gemini-4-neon");
  const rateLimitFlag = useNumberFlag("HOS-4103", 600);
  const slaFlag = useObjectFlag<SLAConfig>("HOS-4104", DEFAULT_SLA);
  const experimentFlag = useStringFlag("HOS-4107", "classic-composer");
  const bigSegmentsStatus = useBigSegmentsStatus();
  const version = useToggleVersion();

  const slaConfig = slaFlag.value;
  const composerVariant = parseComposerVariant(experimentFlag.value);

  return (
    <main>
      <header style={{ display: "flex", alignItems: "center", gap: "12px" }}>
        <ToggleBrandIcon size={36} />
        <h1>Toggle Feature Flags React Example</h1>
      </header>

      <section data-testid="segment-health-badge">{formatBigSegmentsBadge(bigSegmentsStatus)}</section>

      {vipFlag.value ? (
        <section data-testid="vip-workspace-panel" style={{ borderColor: slaConfig.primaryAccentHex }}>
          <h2>VIP Enterprise Workspace Enabled</h2>
          <p data-testid="sla-tier">SLA Tier: {slaConfig.tier} ({slaConfig.maxLatencyMs}ms)</p>
        </section>
      ) : (
        <section data-testid="standard-workspace-panel">
          <h2>Standard Workspace</h2>
          <p data-testid="sla-tier">SLA Tier: {slaConfig.tier} ({slaConfig.maxLatencyMs}ms)</p>
        </section>
      )}

      <dl>
        <dt>AI Routing Model</dt>
        <dd data-testid="ai-model">{aiModelFlag.value}</dd>

        <dt>Tenant Rate Limit</dt>
        <dd data-testid="rate-limit">{rateLimitFlag.value} req/min</dd>

        <dt>A/B Composer Experiment</dt>
        <dd data-testid="experiment-variant">{renderComposerVariant(composerVariant)}</dd>
      </dl>

      <footer data-testid="app-version-footer" data-version={version}>
        Toggle Web SDK v{version}
      </footer>
    </main>
  );
}

export interface DemoAppProps {
  client: ToggleWebClient;
}

export function DemoApp({ client }: DemoAppProps): React.JSX.Element {
  return (
    <ToggleProvider client={client}>
      <FlagDemoDashboard />
    </ToggleProvider>
  );
}
