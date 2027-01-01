import { describe, expect, it, vi } from "vitest";
import {
  ADDIScope,
  HOSScope,
  ToggleNodeClient,
  VERSION,
  VERSION_HEADER,
  bindScope,
  createBootstrapSnapshot,
  createFetchSnapshotHandler,
  expressScopeMiddleware,
  expressSnapshotHandler,
  fastifyScopeHook,
  fastifySnapshotHandler,
  formatCloudLogEntry,
  hashSensitiveValue,
  resolveOtelFlushIntervalMs,
  serializeBootstrapScript,
  validateVersion,
  type ExpressResponseLike,
  type FastifyReplyLike,
  type GOFFFlagDocument,
} from "../src/index.js";

const SAMPLE_DOC: GOFFFlagDocument = {
  "HOS-1001": {
    variations: { off: false, on: true },
    targeting: [
      {
        name: "acme-admin",
        query: 'tenantId in ["tnt_acmecorp", "tnt_ttec_qa"] and role eq "admin"',
        variation: "on",
      },
    ],
    defaultRule: { variation: "off" },
    version: "1.2.0",
  },
  "HOS-1002": {
    variations: { off: false, on: true },
    defaultRule: { variation: "on" },
    metadata: { dependsOn: { "HOS-1001": true } },
    version: "1.0.0",
  },
  "ADDI-2001": {
    variations: { control: "legacy-v1", fast: "neural-v2" },
    targeting: [
      {
        name: "es-en",
        query: 'sourceLang eq "es-MX" and targetLang eq "en-US"',
        variation: "fast",
      },
    ],
    defaultRule: { variation: "control" },
  },
};

describe("@ttec/toggle-node", () => {
  it("validates 5-component VERSION and formats Cloud Logging JSON", () => {
    expect(validateVersion(VERSION)).toBe(true);
    expect(VERSION.startsWith("1.0.0.1.")).toBe(true);
    const line = formatCloudLogEntry({
      severity: "INFO",
      message: "snapshot served",
      playwrightRunId: "run-99",
      playwrightTestId: "test-12",
    });
    const parsed = JSON.parse(line) as Record<string, unknown>;
    expect(parsed["severity"]).toBe("INFO");
    const labels = parsed["logging.googleapis.com/labels"] as Record<string, string>;
    expect(labels["version"]).toBe(VERSION);
    expect(labels["playwright_run_id"]).toBe("run-99");
  });

  it("enforces dormancy matrix and ADDI HMAC pepper safety", async () => {
    const warn = vi.fn();
    const cOff = new ToggleNodeClient({ service: "node-off", endpoint: "", apiKey: "" });
    expect(cOff.state()).toBe("off");
    expect(await cOff.getBooleanValue("HOS-1001", true)).toBe(true);

    const cNoKey = new ToggleNodeClient({
      service: "node-nokey",
      endpoint: "http://relay.local",
      apiKey: "",
      onWarn: warn,
    });
    expect(cNoKey.state()).toBe("off");
    expect(warn).toHaveBeenCalledTimes(1);

    const cKill = new ToggleNodeClient({
      service: "node-kill",
      staticFlags: SAMPLE_DOC,
      featureFlagsEnabled: false,
    });
    expect(cKill.state()).toBe("off");

    const addi = new ADDIScope({
      tenantId: "tnt_addi",
      directoryTn: "+15551234567",
      pepper: "secret-pep",
      sourceLang: "es-MX",
      targetLang: "en-US",
    });
    const ctx = addi.toEvalContext();
    expect(typeof ctx["directoryTnHash"]).toBe("string");
    expect((ctx["directoryTnHash"] as string).length).toBe(16);
    expect(ctx["directoryTn"]).toBeUndefined();
    expect(hashSensitiveValue("+15551234567", "")).toBeUndefined();
  });

  it("isolates concurrent AsyncLocalStorage scopes and evaluates prerequisites + OTel metrics", async () => {
    const client = new ToggleNodeClient({
      service: "addi-ui",
      flagSet: "hos-admin",
      staticFlags: SAMPLE_DOC,
    });

    const [adminRes, viewerRes] = await Promise.all([
      bindScope(
        { subject: "u1", scope: new HOSScope({ tenantId: "tnt_acmecorp", role: "admin" }) },
        async () => {
          await new Promise((r) => setTimeout(r, 10));
          return client.getBooleanDetails("HOS-1002", false);
        },
      ),
      bindScope(
        { subject: "u2", scope: new HOSScope({ tenantId: "tnt_globex", role: "viewer" }) },
        async () => {
          await new Promise((r) => setTimeout(r, 5));
          return client.getBooleanDetails("HOS-1002", false);
        },
      ),
    ]);

    expect(adminRes.value).toBe(true);
    expect(viewerRes.value).toBe(false);
    expect(viewerRes.reason).toBe("PREREQUISITE_FAILED");
    expect(client.metrics.getRecorded().length).toBeGreaterThanOrEqual(2);
    client.shutdown();
  });

  it("serves Fetch, Express, and Fastify snapshot handlers with ETag/304 and rate limiting", async () => {
    const client = new ToggleNodeClient({
      service: "hos-bff",
      staticFlags: SAMPLE_DOC,
    });
    const allowList = { "HOS-1001": false, "HOS-1002": false };
    const claims = {
      subject: "usr_1",
      scope: new HOSScope({ tenantId: "tnt_acmecorp", role: "admin" }),
    };

    // 1. Web Fetch handler
    const fetchHandler = createFetchSnapshotHandler({
      client,
      allowList,
      getClaims: (req) => (req.headers.get("authorization") === "Bearer ok" ? claims : undefined),
      rateLimitPerMinute: 2,
    });

    const rUnauth = await fetchHandler(new Request("http://localhost/v1/flags"));
    expect(rUnauth.status).toBe(401);

    const r1 = await fetchHandler(
      new Request("http://localhost/v1/flags", { headers: { Authorization: "Bearer ok" } }),
    );
    expect(r1.status).toBe(200);
    expect(r1.headers.get(VERSION_HEADER)).toBe(VERSION);
    expect(r1.headers.get("Cache-Control")).toBe("private, no-cache");
    expect(r1.headers.get("Vary")).toBe("Authorization");
    const etag = r1.headers.get("ETag")!;
    expect(etag).toBeTruthy();
    expect(await r1.json()).toEqual({
      enabled: true,
      flags: { "HOS-1001": true, "HOS-1002": true },
      pollAfterSeconds: 30,
    });

    const r2 = await fetchHandler(
      new Request("http://localhost/v1/flags", {
        headers: { Authorization: "Bearer ok", "If-None-Match": etag },
      }),
    );
    expect(r2.status).toBe(304);

    const r3 = await fetchHandler(
      new Request("http://localhost/v1/flags", { headers: { Authorization: "Bearer ok" } }),
    );
    expect(r3.status).toBe(429);

    // 2. Express middleware + snapshot handler
    const expHeaders: Record<string, string> = {};
    let expStatus = 0;
    let expBody = "";
    const expRes: ExpressResponseLike = {
      setHeader(k, v) {
        expHeaders[k] = v;
      },
      status(code) {
        expStatus = code;
        return this;
      },
      send(body = "") {
        expBody = body;
      },
      end() {},
    };
    const expMw = expressScopeMiddleware(() => claims);
    const expSnap = expressSnapshotHandler({ client, allowList, getClaims: () => undefined });
    await new Promise<void>((resolve, reject) => {
      expMw({ method: "GET", headers: {} }, expRes, (err) => {
        if (err) {
          reject(err);
          return;
        }
        void expSnap({ method: "GET", headers: {} }, expRes).then(resolve, reject);
      });
    });
    expect(expStatus).toBe(200);
    expect(expHeaders[VERSION_HEADER]).toBe(VERSION);
    expect(JSON.parse(expBody)).toEqual({
      enabled: true,
      flags: { "HOS-1001": true, "HOS-1002": true },
      pollAfterSeconds: 30,
    });

    // 3. Fastify hook + snapshot handler
    const fastHeaders: Record<string, string> = {};
    let fastStatus = 0;
    let fastBody: unknown;
    const fastReply: FastifyReplyLike = {
      header(k, v) {
        fastHeaders[k] = v;
        return this;
      },
      code(c) {
        fastStatus = c;
        return this;
      },
      send(payload) {
        fastBody = payload;
        return payload;
      },
    };
    const fHook = fastifyScopeHook(() => claims);
    const fSnap = fastifySnapshotHandler({ client, allowList, getClaims: () => undefined });
    await new Promise<void>((resolve, reject) => {
      fHook({ method: "GET", headers: {} }, fastReply, (err) => {
        if (err) {
          reject(err);
          return;
        }
        void fSnap({ method: "GET", headers: {} }, fastReply).then(() => resolve(), reject);
      });
    });
    expect(fastStatus).toBe(200);
    expect(fastHeaders[VERSION_HEADER]).toBe(VERSION);
    expect(JSON.parse(String(fastBody))).toEqual({
      enabled: true,
      flags: { "HOS-1001": true, "HOS-1002": true },
      pollAfterSeconds: 30,
    });

    // 4. SSR Bootstrap hydration & XSS escaping
    const boot = await createBootstrapSnapshot(client, claims.scope, allowList);
    expect(boot.version).toBe(VERSION);
    expect(boot.flags["HOS-1001"]).toBe(true);
    const script = serializeBootstrapScript(boot);
    expect(script).toContain("__TOGGLE_BOOTSTRAP__");
    expect(script).toContain("flagsEnabled:true");
    expect(script).not.toContain("</script>");

    client.shutdown();
  });

  it("enforces zero network I/O when disabled and bounds startup on hanging relay", async () => {
    const fetchSpy = vi.fn(
      (_input: Parameters<typeof fetch>[0], init?: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => reject(new Error("aborted")));
        }),
    ) as unknown as typeof fetch;

    // 1. featureFlagsEnabled=false must never call fetch even in OFREP mode.
    const cDisabledOfrep = new ToggleNodeClient({
      service: "node-ofrep-off",
      mode: "ofrep",
      endpoint: "http://relay.local",
      apiKey: "tgl_sdk_dev_123",
      featureFlagsEnabled: false,
      fetchImpl: fetchSpy,
    });
    await cDisabledOfrep.connect();
    expect(cDisabledOfrep.state()).toBe("off");
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(await cDisabledOfrep.getBooleanValue("demo.api.toggle-live-check", false)).toBe(false);
    cDisabledOfrep.shutdown();

    // 2. Hanging relay respects bootstrapTimeoutMs and degrades without throwing.
    const started = Date.now();
    const cTimeout = new ToggleNodeClient({
      service: "node-timeout",
      endpoint: "http://relay.local/flags",
      apiKey: "tgl_sdk_dev_123",
      bootstrapTimeoutMs: 40,
      retryInitialMs: 60_000,
      fetchImpl: fetchSpy,
    });
    await cTimeout.connect();
    expect(Date.now() - started).toBeLessThan(1_000);
    expect(cTimeout.state()).toBe("degraded");
    expect(await cTimeout.getBooleanValue("ops-demo-api-toggle-live-check", false)).toBe(false);
    cTimeout.shutdown();

    // 3. Empty legacy env vars fall through to TOGGLE_RELAY_URL / TOGGLE_SERVER_SDK_KEY.
    const prevGoffUrl = process.env["GOFF_PROXY_URL"];
    const prevGoffKey = process.env["GOFF_API_KEY"];
    const prevToggleUrl = process.env["TOGGLE_RELAY_URL"];
    const prevToggleKey = process.env["TOGGLE_SERVER_SDK_KEY"];
    try {
      process.env["GOFF_PROXY_URL"] = "";
      process.env["GOFF_API_KEY"] = "   ";
      process.env["TOGGLE_RELAY_URL"] = "http://fallback-relay.local/flags";
      process.env["TOGGLE_SERVER_SDK_KEY"] = "tgl_sdk_dev_fallback";

      const seen: Array<{ url: string; auth: string }> = [];
      const okFetch = vi.fn(async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
        const headers = new Headers(init?.headers);
        seen.push({ url: String(input), auth: headers.get("Authorization") ?? "" });
        return new Response(
          JSON.stringify({
            "ops-demo-api-toggle-live-check": {
              variations: { on: true, off: false },
              defaultRule: { variation: "on" },
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }) as unknown as typeof fetch;

      const cEnv = new ToggleNodeClient({
        service: "node-env-fallback",
        fetchImpl: okFetch,
        pollIntervalMs: 60_000,
      });
      await cEnv.connect();
      expect(cEnv.state()).toBe("on");
      expect(seen).toEqual([
        { url: "http://fallback-relay.local/flags", auth: "Bearer tgl_sdk_dev_fallback" },
      ]);
      expect(
        await cEnv.getBooleanValue("ops-demo-api-toggle-live-check", false, {
          targetingKey: "tnt_demo",
        }),
      ).toBe(true);
      cEnv.shutdown();
    } finally {
      if (prevGoffUrl === undefined) delete process.env["GOFF_PROXY_URL"];
      else process.env["GOFF_PROXY_URL"] = prevGoffUrl;
      if (prevGoffKey === undefined) delete process.env["GOFF_API_KEY"];
      else process.env["GOFF_API_KEY"] = prevGoffKey;
      if (prevToggleUrl === undefined) delete process.env["TOGGLE_RELAY_URL"];
      else process.env["TOGGLE_RELAY_URL"] = prevToggleUrl;
      if (prevToggleKey === undefined) delete process.env["TOGGLE_SERVER_SDK_KEY"];
      else process.env["TOGGLE_SERVER_SDK_KEY"] = prevToggleKey;
    }

    // 4. Stalled response body after headers still honors bootstrapTimeoutMs.
    const bodyHangFetch = vi.fn(async (_input: Parameters<typeof fetch>[0], init?: RequestInit) => ({
      status: 200,
      ok: true,
      headers: new Headers(),
      json: () =>
        new Promise((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => reject(new Error("body aborted")));
        }),
    })) as unknown as typeof fetch;

    const bodyStart = Date.now();
    const cBodyHang = new ToggleNodeClient({
      service: "node-body-hang",
      endpoint: "http://relay.local/flags",
      apiKey: "tgl_sdk_dev_123",
      bootstrapTimeoutMs: 40,
      retryInitialMs: 60_000,
      fetchImpl: bodyHangFetch,
    });
    await cBodyHang.connect();
    expect(Date.now() - bodyStart).toBeLessThan(1_000);
    expect(cBodyHang.state()).toBe("degraded");
    cBodyHang.shutdown();

    // 5. shutdown() during in-flight connect() must not start polling or mutate state.
    let resolveInFlight!: (res: Response) => void;
    let pollCalls = 0;
    const inflightFetch = vi.fn(() => {
      pollCalls += 1;
      return new Promise<Response>((resolve) => {
        resolveInFlight = resolve;
      });
    }) as unknown as typeof fetch;

    const cRace = new ToggleNodeClient({
      service: "node-shutdown-race",
      endpoint: "http://relay.local/flags",
      apiKey: "tgl_sdk_dev_123",
      pollIntervalMs: 25,
      fetchImpl: inflightFetch,
    });
    const connectPromise = cRace.connect();
    cRace.shutdown();
    resolveInFlight(
      new Response(JSON.stringify({}), { status: 200, headers: { "Content-Type": "application/json" } }),
    );
    await connectPromise;
    await new Promise((r) => setTimeout(r, 80));
    expect(cRace.state()).toBe("off");
    expect(pollCalls).toBe(1);
  });

  it("parses OTel flush interval ms and duration strings strictly without 5s->5ms truncation", () => {
    expect(resolveOtelFlushIntervalMs(undefined, {})).toBe(5000);
    expect(resolveOtelFlushIntervalMs(undefined, { TOGGLE_OTEL_FLUSH_INTERVAL_MS: "2500" })).toBe(2500);
    expect(resolveOtelFlushIntervalMs(undefined, { TOGGLE_OTEL_FLUSH_INTERVAL: "5s" })).toBe(5000);
    expect(resolveOtelFlushIntervalMs(undefined, { TOGGLE_OTEL_FLUSH_INTERVAL_MS: "", OTEL_METRIC_EXPORT_INTERVAL: "3000" })).toBe(3000);
    expect(resolveOtelFlushIntervalMs(undefined, { TOGGLE_OTEL_FLUSH_INTERVAL_MS: "5s" })).toBe(5000);
    expect(resolveOtelFlushIntervalMs(undefined, { TOGGLE_OTEL_FLUSH_INTERVAL_MS: "bad" })).toBe(5000);
  });
});
