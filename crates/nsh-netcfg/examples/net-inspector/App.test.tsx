import { expect, open, test } from "nsh/test";

test("renders network control center across overview, proxy, PAC rules, stack, and live DNS diagnostics", async () => {
  const app = await open("./App.tsx", {
    platform: "linux",
    width: 1024,
    height: 720,
    network: "live",
  });

  await app.waitUntil(() => app.texts().some((line) => line.startsWith("Snapshot #1 ·")), {
    timeout: 10000,
  });
  expect(app.texts().some((line) => line === "Network Control Center")).toBe(true);
  expect(app.texts().some((line) => line === "NETWORK STACK")).toBe(true);
  expect(app.texts().some((line) => line === "Host Network Posture")).toBe(true);

  await app.press("System Proxy");
  await app.waitFor("text:System Proxy Configuration");
  expect(app.texts().some((line) => line.startsWith("Transactional ProxyGuard Overrides ("))).toBe(true);

  await app.press("PAC Rules");
  await app.waitFor("text:PAC & Proxy Rule Evaluator");
  expect(app.texts().some((line) => line === "ACTION: PROXY")).toBe(true);

  await app.press("Test LAN URL");
  await app.waitUntil(() => app.texts().some((line) => line === "ACTION: DIRECT"), {
    timeout: 5000,
  });
  expect(app.texts().some((line) => line === "BYPASSED")).toBe(true);

  await app.press("Test Reject URL");
  await app.waitUntil(() => app.texts().some((line) => line === "ACTION: REJECT"), {
    timeout: 5000,
  });

  await app.press("Test IPv6 ULA");
  await app.waitUntil(() => app.texts().some((line) => line === "ACTION: DIRECT"), {
    timeout: 5000,
  });
  expect(app.texts().some((line) => line === "BYPASSED")).toBe(true);

  await app.press("Stack & Sockets");
  await app.waitUntil(() => app.texts().some((line) => line.startsWith("Routing Table (")), {
    timeout: 5000,
  });
  expect(app.texts().some((line) => line.startsWith("Listening Sockets ("))).toBe(true);

  await app.type("id:filter-input", "__no_match_token__");
  await app.waitFor("text:No matching routing table entries.");
  await app.press("Clear");
  await app.waitUntil(
    () => app.texts().some((line) => line.startsWith("Routing Table (")),
    { timeout: 5000 },
  );

  await app.press("Diagnostics");
  await app.waitFor("text:Active DNS Probe");
  await app.press("Resolve Localhost");
  await app.waitUntil(() => app.texts().some((line) => line === "Resolved localhost"), {
    timeout: 10000,
  });

  await app.press("Raw JSON");
  await app.waitUntil(
    () => app.texts().some((line) => line.includes('"proxy":') && line.includes('"routes":')),
    {
      timeout: 5000,
    },
  );

  await app.press("Summary");
  await app.waitUntil(
    () => app.texts().some((line) => line.includes("=== nsh-netcfg Network Diagnostics Report")),
    { timeout: 5000 },
  );

  await app.press("Auto: OFF");
  await app.waitFor("text:Auto: ON (3s)");
  await app.press("Auto: ON (3s)");
  await app.waitFor("text:Auto: OFF");

  await app.press("Refresh");
  await app.waitUntil(() => app.texts().some((line) => line.startsWith("Snapshot #2 ·")), {
    timeout: 5000,
  });
});

test("adapts navigation layout on mobile viewport", async () => {
  const mobile = await open("./App.tsx", {
    platform: "ios",
    width: 390,
    height: 844,
    network: "live",
  });
  await mobile.waitUntil(() => mobile.texts().some((line) => line.startsWith("Snapshot #1 ·")), {
    timeout: 10000,
  });
  expect(mobile.texts().some((line) => line === "NETWORK STACK")).toBe(false);
  expect(mobile.texts().some((line) => line.includes("Runtime: ios"))).toBe(true);
});
