// SPDX-License-Identifier: MIT
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"

	"github.com/smlsr/toggle-sdk/sdks/go/flags"
	"go.opentelemetry.io/otel"
)

func main() {
	ctx := context.Background()

	replica, err := DemoSegmentReplica(false)
	if err != nil {
		log.Fatalf("init segment replica: %v", err)
	}

	rt := flags.InitRuntime(ctx, "toggle-go-examples",
		flags.WithStaticFlags(DemoFlagsDocument()),
		flags.WithSegmentReplica(replica),
	)
	defer func() { _ = rt.Shutdown(ctx) }()

	client := rt.Client()
	evalCtx := BuildRichEvalContext(RichContextInput{
		TenantID: "tnt_acmecorp",
		LobID:    "healthcare",
		UserID:   "usr_agent_42",
		Role:     "supervisor",
		SiteID:   "site_denver_01",
		QueueID:  "q_vip_claims",
		Channel:  "voice",
		RawEmail: "alice@acmecorp.example",
		EmailPep: "demo-email-pepper",
	})

	releaseGate, _ := client.BooleanValueDetails(ctx, "HOS-4101", false, evalCtx)
	killSwitch, _ := client.BooleanValue(ctx, "ops-kill-legacy-ivr", false, evalCtx)
	aiModel, _ := client.StringValue(ctx, "HOS-4102", "gemini-4-neon", evalCtx)
	queueStrategy, _ := client.StringValue(ctx, "HOS-4105", "fifo-default", evalCtx)
	rateLimit, _ := client.IntValue(ctx, "HOS-4103", 600, evalCtx)
	confidence, _ := client.FloatValue(ctx, "HOS-4106", 0.82, evalCtx)
	slaCfg, _ := EvaluateSLAConfig(ctx, client, evalCtx)
	expVal, expVar, _ := EvaluateExperimentWithTelemetry(ctx, client, evalCtx, otel.Meter("toggle-go-examples"), true)
	prereqChild, _ := client.BooleanValueDetails(ctx, "HOS-4108", false, evalCtx)

	summary := map[string]any{
		"sdkVersion":        flags.Version,
		"bigSegmentsStatus": releaseGate.FlagMetadata[flags.BigSegmentsMetadataKey],
		"booleanRelease":    releaseGate.Value,
		"booleanKillSwitch": killSwitch,
		"stringAIModel":     aiModel,
		"stringQueue":       queueStrategy,
		"intRateLimit":      rateLimit,
		"floatConfidence":   confidence,
		"objectSLAConfig":   slaCfg,
		"experiment":        map[string]string{"variant": expVar, "value": expVal},
		"prerequisiteChild": map[string]any{"value": prereqChild.Value, "reason": prereqChild.Reason},
	}

	out, _ := json.MarshalIndent(summary, "", "  ")
	fmt.Println(string(out))
}
