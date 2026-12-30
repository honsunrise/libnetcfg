import { cleanup, computed, mount, platform, Scroll, signal, Text, View, windowSize } from "nsh";
import { Input } from "nsh/base";
import { Window } from "nsh/desktop";
import {
  NetCfg,
  type DnsResolveResult,
  type NetworkStackSnapshot,
  type ProxyActionKind,
  type ProxyDecision,
  type ProxyEndpoint,
  type ProxyOverrideInfo,
  type ProxyRule,
} from "nsh-netcfg";
import {
  ActionPill,
  Badge,
  type BadgeTone,
  EmptyState,
  KeyValueRow,
  KpiCard,
  latencyTone,
  MeterBar,
  NavItem,
  SectionCard,
} from "./components";

type TabId = "overview" | "proxy" | "rules" | "stack" | "diagnostics";

const DEFAULT_RULES: ProxyRule[] = [
  {
    name: "lan-direct",
    kind: "cidr",
    pattern: "192.168.0.0/16",
    action: "direct",
  },
  {
    name: "ipv6-ula-direct",
    kind: "cidr",
    pattern: "fc00::/7",
    action: "direct",
  },
  {
    name: "reject-tracker",
    kind: "domain-keyword",
    pattern: "tracker",
    action: "reject",
  },
  {
    name: "corp-proxy",
    kind: "domain-suffix",
    pattern: "example.com",
    action: "proxy",
    proxy: "http://127.0.0.1:7890",
  },
  {
    name: "alt-https-port",
    kind: "port",
    pattern: "8443",
    action: "proxy",
    proxy: "socks5://127.0.0.1:7891",
  },
];

const DEFAULT_BYPASS_RULES = ["<local>", "192.168.0.0/16", "fc00::/7", "*.internal"];

function formatError(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function formatEndpoint(ep?: ProxyEndpoint | null): string {
  if (!ep) return "none";
  const host = ep.host.includes(":") ? `[${ep.host}]` : ep.host;
  return `${host}:${ep.port} (${ep.enabled ? "enabled" : "disabled"})`;
}

function actionTone(action: ProxyActionKind): BadgeTone {
  switch (action) {
    case "direct":
      return "good";
    case "proxy":
      return "accent";
    case "reject":
      return "danger";
  }
}

function matchesFilter(query: string, ...fields: Array<string | number | null | undefined>): boolean {
  const needle = query.trim().toLowerCase();
  if (!needle) return true;
  return fields.some((f) => (f !== null && f !== undefined ? String(f).toLowerCase().includes(needle) : false));
}

function buildDiagnosticsSummary(snap: NetworkStackSnapshot, sampleCount: number): string {
  const defaultRoutes = snap.routes.filter((r) => r.isDefault);
  const lines = [
    `=== nsh-netcfg Network Diagnostics Report (Snapshot #${sampleCount}) ===`,
    `Host Runtime   : ${platform.os} (${platform.desktop ? "desktop" : "mobile/web"})`,
    `System Proxy   : ${snap.proxy.enabled ? "ENABLED" : "DIRECT"} (source=${snap.proxy.source})`,
    `  HTTP         : ${formatEndpoint(snap.proxy.http)}`,
    `  HTTPS        : ${formatEndpoint(snap.proxy.https)}`,
    `  SOCKS5       : ${formatEndpoint(snap.proxy.socks5)}`,
    `  PAC URL      : ${snap.proxy.pacUrl ?? "none"}`,
    `  Bypass Rules : ${snap.proxy.bypass.length}`,
    `Routes         : ${snap.routes.length} total (${defaultRoutes.length} default)`,
    `DNS Config     : source=${snap.dns.source || "unknown"}, servers=[${snap.dns.nameservers.join(", ") || "none"}]`,
    `Hosts Entries  : ${snap.hosts.length}`,
    `Listening Ports: ${snap.listeningPorts.length}`,
  ];
  return lines.join("\n");
}

function OverviewTab(props: {
  snap: NetworkStackSnapshot;
  overrides: ProxyOverrideInfo[];
  localhostIps: string[];
}) {
  const s = props.snap;
  const defaultRoutes = s.routes.filter((r) => r.isDefault);
  const v4Routes = s.routes.filter((r) => r.family === "ipv4").length;
  const v6Routes = s.routes.filter((r) => r.family === "ipv6").length;
  const tcpListeners = s.listeningPorts.filter((p) => p.protocol === "tcp" || p.protocol === "tcp6").length;
  const udpListeners = s.listeningPorts.length - tcpListeners;
  const primaryGw = defaultRoutes.find((r) => r.gateway)?.gateway ?? "on-link";

  return (
    <View class="gap-4">
      <View class="rounded-xl border border-border bg-card p-5 gap-3">
        <View class="flex-row flex-wrap items-center justify-between gap-2">
          <View class="gap-1 flex-1 min-w-[200px]">
            <Text class="text-lg font-semibold text-foreground">Host Network Posture</Text>
            <Text class="text-xs text-muted-foreground">
              {`Runtime: ${platform.os} (${platform.desktop ? "desktop" : "mobile/web"}) · Primary Gateway: ${primaryGw} · DNS Source: ${s.dns.source || "unknown"}`}
            </Text>
          </View>
          <View class="flex-row flex-wrap gap-1.5">
            <Badge
              label={s.proxy.enabled ? `PROXY: ${s.proxy.source.toUpperCase()}` : "DIRECT"}
              tone={s.proxy.enabled ? "accent" : "good"}
            />
            <Badge
              label={`${props.overrides.length} Active Guard${props.overrides.length === 1 ? "" : "s"}`}
              tone={props.overrides.length > 0 ? "warn" : "neutral"}
            />
          </View>
        </View>
        <View class="flex-row flex-wrap gap-2">
          <Badge label={`${v4Routes} IPv4 · ${v6Routes} IPv6 Routes`} />
          <Badge label={`${s.dns.nameservers.length} Nameservers`} />
          <Badge label={`${s.hosts.length} Hosts Rules`} />
          <Badge label={`${tcpListeners} TCP · ${udpListeners} UDP Listeners`} />
        </View>
      </View>

      <View class="flex-row flex-wrap gap-3">
        <KpiCard
          title="System Proxy"
          value={s.proxy.enabled ? s.proxy.source.toUpperCase() : "Direct"}
          subtitle={
            s.proxy.pacUrl
              ? `PAC: ${s.proxy.pacUrl}`
              : `HTTP: ${s.proxy.http ? `${s.proxy.http.host}:${s.proxy.http.port}` : "none"} · ${s.proxy.bypass.length} bypass`
          }
          badge={s.proxy.enabled ? "ACTIVE" : "OFF"}
          badgeTone={s.proxy.enabled ? "accent" : "good"}
        />
        <KpiCard
          title="Routing Table"
          value={`${s.routes.length} Routes`}
          subtitle={`${defaultRoutes.length} default · GW ${primaryGw}`}
          badge={`${v4Routes}v4/${v6Routes}v6`}
          badgeTone="accent"
          meterPercent={s.routes.length > 0 ? Math.min(100, (defaultRoutes.length / Math.max(1, s.routes.length)) * 100) : 0}
          meterTone="accent"
        />
        <KpiCard
          title="DNS & Hosts"
          value={`${s.dns.nameservers.length} DNS`}
          subtitle={`${s.dns.searchDomains.length} search domain(s) · ${s.hosts.length} hosts entry(s)`}
          badge={s.dns.source || "resolver"}
          badgeTone={s.dns.nameservers.length > 0 ? "good" : "warn"}
        />
        <KpiCard
          title="Listening Sockets"
          value={`${s.listeningPorts.length} Bound`}
          subtitle={`${tcpListeners} TCP LISTEN · ${udpListeners} UDP BOUND`}
          badge={tcpListeners > 0 ? "TCP+UDP" : "SOCKETS"}
          badgeTone="good"
          meterPercent={s.listeningPorts.length > 0 ? Math.min(100, (tcpListeners / s.listeningPorts.length) * 100) : 0}
          meterTone="good"
        />
      </View>

      <View class="flex-row flex-wrap gap-3">
        <View class="min-w-[260px] flex-1">
          <SectionCard
            title="Proxy Endpoints"
            subtitle="Active OS or environment proxy routing"
            badge={s.proxy.source}
            badgeTone={s.proxy.enabled ? "accent" : "neutral"}
          >
            <KeyValueRow label="HTTP Proxy" value={formatEndpoint(s.proxy.http)} />
            <KeyValueRow label="HTTPS Proxy" value={formatEndpoint(s.proxy.https)} />
            <KeyValueRow label="SOCKS5 Proxy" value={formatEndpoint(s.proxy.socks5)} />
            <KeyValueRow label="PAC Auto-Config" value={s.proxy.pacUrl ?? "none"} />
            <KeyValueRow label="Network Service" value={s.proxy.networkService ?? "default"} />
          </SectionCard>
        </View>
        <View class="min-w-[260px] flex-1">
          <SectionCard
            title="Resolver & Loopback"
            subtitle="Configured DNS servers and /etc/hosts lookup"
            badge={s.dns.source || "DNS"}
            badgeTone="good"
          >
            <KeyValueRow label="Nameservers" value={s.dns.nameservers.join(", ") || "none"} />
            <KeyValueRow label="Search Domains" value={s.dns.searchDomains.join(", ") || "none"} />
            <KeyValueRow label="Resolver Options" value={s.dns.options.join(", ") || "none"} />
            <KeyValueRow
              label="Hosts lookup(localhost)"
              value={props.localhostIps.join(", ") || "none"}
            />
          </SectionCard>
        </View>
      </View>
    </View>
  );
}

function ProxyTab(props: {
  snap: NetworkStackSnapshot;
  overrides: ProxyOverrideInfo[];
  filter: string;
}) {
  const p = props.snap.proxy;
  const filteredBypass = p.bypass.filter((item) => matchesFilter(props.filter, item));

  return (
    <View class="gap-3">
      <SectionCard
        title="System Proxy Configuration"
        subtitle="Cross-platform OS proxy settings (GNOME / KDE / macOS scutil / Windows Registry / Env)"
        badge={p.enabled ? "ENABLED" : "DIRECT"}
        badgeTone={p.enabled ? "accent" : "good"}
      >
        <KeyValueRow label="Backend Source" value={p.source} />
        <KeyValueRow label="HTTP Endpoint" value={formatEndpoint(p.http)} />
        <KeyValueRow label="HTTPS Endpoint" value={formatEndpoint(p.https)} />
        <KeyValueRow label="SOCKS5 Endpoint" value={formatEndpoint(p.socks5)} />
        <KeyValueRow label="PAC Script URL" value={p.pacUrl ?? "none"} />
        <KeyValueRow label="Network Service" value={p.networkService ?? "auto-detected"} />
      </SectionCard>

      <SectionCard
        title={`Bypass Rules (${filteredBypass.length} / ${p.bypass.length})`}
        subtitle="Hosts, domains, CIDRs, and <local> patterns exempt from proxying"
        badge="no_proxy"
      >
        {filteredBypass.length === 0 ? (
          <EmptyState message="No matching system proxy bypass rules." />
        ) : (
          <View class="flex-row flex-wrap gap-1.5 pt-1">
            {filteredBypass.map((pattern) => (
              <Badge label={pattern} tone="neutral" />
            ))}
          </View>
        )}
      </SectionCard>

      <SectionCard
        title={`Transactional ProxyGuard Overrides (${props.overrides.length})`}
        subtitle="RAII system proxy overrides automatically restored in LIFO order on VM close"
        badge={props.overrides.length > 0 ? "ACTIVE" : "IDLE"}
        badgeTone={props.overrides.length > 0 ? "warn" : "good"}
      >
        {props.overrides.length === 0 ? (
          <EmptyState message="No active transactional proxy overrides in this VM session." />
        ) : (
          props.overrides.map((ov) => (
            <View class="rounded-lg border border-border/60 bg-secondary/30 p-3 gap-1">
              <View class="flex-row items-center justify-between gap-2">
                <Text class="text-xs font-semibold text-foreground">{ov.guardId}</Text>
                <Badge label={ov.active ? "ACTIVE" : "RESTORED"} tone={ov.active ? "warn" : "good"} />
              </View>
              <Text class="text-[11px] text-muted-foreground">
                {`Applied HTTP: ${formatEndpoint(ov.applied.http)} · Previous source: ${ov.previous.source}`}
              </Text>
            </View>
          ))
        )}
      </SectionCard>
    </View>
  );
}

function RulesTab(props: {
  url: string;
  onUrlChange: (url: string) => void;
  onEvaluate: (url: string) => void;
  decision: ProxyDecision | null;
  bypassed: boolean;
  ruleError: string | null;
}) {
  const dec = () => props.decision;
  const host = () => props.decision?.host ?? "";

  return (
    <View class="gap-3">
      <SectionCard
        title="PAC & Proxy Rule Evaluator"
        subtitle="Evaluate any URL against ordered CIDR, domain, keyword, port, and scheme rules"
        badge={dec() ? dec()!.action.toUpperCase() : "READY"}
        badgeTone={dec() ? actionTone(dec()!.action) : "neutral"}
      >
        <View class="flex-row items-center gap-2">
          <View class="flex-1">
            <Input
              testID="url-input"
              value={props.url}
              placeholder="https://api.example.com/v1/status"
              onChange={({ value }) => props.onUrlChange(value)}
              class="h-8 rounded-lg border border-border bg-background px-3 text-xs text-foreground"
            />
          </View>
          <ActionPill label="Evaluate" active onPress={() => props.onEvaluate(props.url)} />
        </View>

        <View class="flex-row flex-wrap gap-2 pt-1">
          <ActionPill
            label="Test Proxy URL"
            active={props.url === "https://api.example.com/v1/status"}
            onPress={() => props.onEvaluate("https://api.example.com/v1/status")}
          />
          <ActionPill
            label="Test LAN URL"
            active={props.url === "http://192.168.1.50:8080/health"}
            onPress={() => props.onEvaluate("http://192.168.1.50:8080/health")}
          />
          <ActionPill
            label="Test Reject URL"
            active={props.url === "https://ads.tracker.net/pixel"}
            onPress={() => props.onEvaluate("https://ads.tracker.net/pixel")}
          />
          <ActionPill
            label="Test IPv6 ULA"
            active={props.url === "http://[fd12::1]:9000/metrics"}
            onPress={() => props.onEvaluate("http://[fd12::1]:9000/metrics")}
          />
        </View>

        {props.ruleError ? (
          <View class="rounded-lg border border-rose-500/40 bg-rose-500/10 p-2.5">
            <Text class="text-xs text-rose-600">{props.ruleError}</Text>
          </View>
        ) : null}

        {dec() ? (
          <View class="rounded-lg border border-border/70 bg-secondary/30 p-3 gap-2">
            <View class="flex-row flex-wrap items-center justify-between gap-2">
              <Text class="text-xs font-semibold text-foreground">{dec()!.url}</Text>
              <View class="flex-row gap-1.5">
                <Badge label={`ACTION: ${dec()!.action.toUpperCase()}`} tone={actionTone(dec()!.action)} />
                <Badge
                  label={props.bypassed ? "BYPASSED" : "NOT BYPASSED"}
                  tone={props.bypassed ? "good" : "neutral"}
                />
              </View>
            </View>
            <KeyValueRow label="Normalized Target" value={`${dec()!.scheme}://${dec()!.host}:${dec()!.port}`} />
            <KeyValueRow
              label="Matched Rule"
              value={
                dec()!.matchedRuleIndex !== undefined && dec()!.matchedRuleIndex !== null
                  ? `#${dec()!.matchedRuleIndex} ${dec()!.matchedRuleName ?? "unnamed"} (${dec()!.matchedPattern ?? "*"})`
                  : "Default fallback (direct)"
              }
            />
            <KeyValueRow label="Selected Proxy" value={dec()!.proxy ?? "none (direct)"} />
          </View>
        ) : null}
      </SectionCard>

      {host() ? (
        <SectionCard
          title="PAC Helper Inspection"
          subtitle={`Live helper evaluation for host "${host()}"`}
          badge="PAC"
          badgeTone="accent"
        >
          <KeyValueRow label="isPlainHostName(host)" value={NetCfg.isPlainHostName(host()) ? "true" : "false"} />
          <KeyValueRow
            label='dnsDomainIs(host, ".example.com")'
            value={NetCfg.dnsDomainIs(host(), ".example.com") ? "true" : "false"}
          />
          <KeyValueRow
            label='isInCidr(host, "192.168.0.0/16")'
            value={NetCfg.isInCidr(host(), "192.168.0.0/16") ? "true" : "false"}
          />
          <KeyValueRow
            label='shExpMatch(host, "*tracker*")'
            value={NetCfg.shExpMatch(host(), "*tracker*") ? "true" : "false"}
          />
        </SectionCard>
      ) : null}

      <SectionCard
        title={`Ordered Rule Table (${DEFAULT_RULES.length} rules)`}
        subtitle="Evaluated top-to-bottom; first matching rule wins"
      >
        {DEFAULT_RULES.map((rule, idx) => (
          <View
            class={
              dec()?.matchedRuleIndex === idx
                ? "rounded-lg border border-primary/50 bg-primary/10 p-2.5 gap-1"
                : "rounded-lg border border-border/60 bg-secondary/30 p-2.5 gap-1"
            }
          >
            <View class="flex-row flex-wrap items-center justify-between gap-2">
              <Text class="text-xs font-semibold text-foreground">
                {`#${idx} ${rule.name ?? "rule"} · ${rule.kind} = ${rule.pattern}`}
              </Text>
              <View class="flex-row gap-1">
                {dec()?.matchedRuleIndex === idx ? <Badge label="MATCHED" tone="accent" /> : null}
                <Badge label={rule.action.toUpperCase()} tone={actionTone(rule.action)} />
              </View>
            </View>
            {rule.proxy ? (
              <Text class="text-[11px] text-muted-foreground">{`Upstream: ${rule.proxy}`}</Text>
            ) : null}
          </View>
        ))}
      </SectionCard>
    </View>
  );
}

function StackTab(props: { snap: NetworkStackSnapshot; filter: string }) {
  const q = props.filter;
  const routes = props.snap.routes.filter((r) =>
    matchesFilter(q, r.family, r.destination, r.prefixLen, r.gateway, r.interface, r.flags),
  );
  const hosts = props.snap.hosts.filter((h) =>
    matchesFilter(q, h.ip, h.hostnames.join(" "), h.comment),
  );
  const sockets = props.snap.listeningPorts.filter((s) =>
    matchesFilter(q, s.protocol, s.localAddress, s.port, s.state),
  );

  return (
    <View class="gap-3">
      <SectionCard
        title={`Routing Table (${routes.length} / ${props.snap.routes.length})`}
        subtitle="Active host IPv4 and IPv6 kernel routes"
        badge="L3"
        badgeTone="accent"
      >
        {routes.length === 0 ? (
          <EmptyState message="No matching routing table entries." />
        ) : (
          routes.slice(0, 16).map((route) => (
            <View class="rounded-lg border border-border/60 bg-secondary/30 p-2.5 gap-1">
              <View class="flex-row flex-wrap items-center justify-between gap-2">
                <Text class="text-xs font-semibold text-foreground">
                  {`${route.destination}/${route.prefixLen}`}
                </Text>
                <View class="flex-row gap-1">
                  <Badge label={route.family.toUpperCase()} tone="accent" />
                  {route.isDefault ? <Badge label="DEFAULT" tone="good" /> : null}
                  {route.flags ? <Badge label={route.flags} /> : null}
                </View>
              </View>
              <Text class="text-[11px] text-muted-foreground">
                {`Gateway: ${route.gateway ?? "on-link"} · Interface: ${route.interface} · Metric: ${route.metric}`}
              </Text>
            </View>
          ))
        )}
      </SectionCard>

      <SectionCard
        title={`Listening Sockets (${sockets.length} / ${props.snap.listeningPorts.length})`}
        subtitle="Local TCP LISTEN and UDP BOUND sockets"
        badge="L4"
      >
        {sockets.length === 0 ? (
          <EmptyState message="No matching local listening sockets." />
        ) : (
          sockets.slice(0, 16).map((sock) => (
            <View class="flex-row items-center justify-between border-b border-border/60 py-1.5 gap-3">
              <Text class="text-xs font-medium text-foreground">
                {`${sock.localAddress}:${sock.port}`}
              </Text>
              <View class="flex-row gap-1">
                <Badge label={sock.protocol.toUpperCase()} tone="accent" />
                <Badge label={sock.state} tone={sock.state === "LISTEN" ? "good" : "neutral"} />
              </View>
            </View>
          ))
        )}
      </SectionCard>

      <SectionCard
        title={`DNS & System Hosts (${hosts.length} / ${props.snap.hosts.length})`}
        subtitle={`Resolver source: ${props.snap.dns.source || "unknown"}`}
        badge={`${props.snap.dns.nameservers.length} NS`}
        badgeTone="good"
      >
        <KeyValueRow label="Nameservers" value={props.snap.dns.nameservers.join(", ") || "none"} />
        <KeyValueRow label="Search Domains" value={props.snap.dns.searchDomains.join(", ") || "none"} />
        {hosts.length === 0 ? (
          <EmptyState message="No matching hosts file entries." />
        ) : (
          hosts.slice(0, 12).map((entry) => (
            <KeyValueRow
              label={entry.ip}
              value={`${entry.hostnames.join(", ")}${entry.comment ? ` (# ${entry.comment})` : ""}`}
            />
          ))
        )}
      </SectionCard>
    </View>
  );
}

function DiagnosticsTab(props: {
  snap: NetworkStackSnapshot;
  sampleCount: number;
  dnsResult: DnsResolveResult | null;
  dnsError: string | null;
  dnsBusy: boolean;
  onRunDns: () => void;
  reportMode: "summary" | "json";
  onReportModeChange: (mode: "summary" | "json") => void;
}) {
  const rawJson = () => JSON.stringify(props.snap, null, 2);
  const reportText = () => {
    if (props.reportMode === "summary") {
      return buildDiagnosticsSummary(props.snap, props.sampleCount);
    }
    const full = rawJson();
    if (full.length <= 6000) return full;
    return `${full.slice(0, 6000)}\n... [truncated preview: showing 6,000 of ${full.length} chars]`;
  };

  return (
    <View class="gap-3">
      <SectionCard
        title="Active DNS Probe"
        subtitle="Runs real async OS DNS resolution via NetCfg.dnsResolve"
        badge={props.dnsResult ? `${props.dnsResult.elapsedMs} ms` : "LIVE"}
        badgeTone={props.dnsResult ? latencyTone(props.dnsResult.elapsedMs) : "accent"}
      >
        <View class="flex-row flex-wrap items-center gap-2">
          <ActionPill
            label={props.dnsBusy ? "Resolving..." : "Resolve Localhost"}
            active
            onPress={props.onRunDns}
          />
        </View>
        {props.dnsError ? (
          <View class="rounded-lg border border-rose-500/40 bg-rose-500/10 p-2.5">
            <Text class="text-xs text-rose-600">{props.dnsError}</Text>
          </View>
        ) : null}
        {props.dnsResult ? (
          <View class="rounded-lg border border-border/70 bg-secondary/30 p-3 gap-2">
            <MeterBar
              percent={Math.min(100, Math.max(8, props.dnsResult.elapsedMs * 2))}
              tone={latencyTone(props.dnsResult.elapsedMs)}
              label={`Resolved ${props.dnsResult.host}`}
              valueLabel={`${props.dnsResult.elapsedMs} ms`}
            />
            <KeyValueRow label="IPv4 Addresses" value={props.dnsResult.ipv4.join(", ") || "none"} />
            <KeyValueRow label="IPv6 Addresses" value={props.dnsResult.ipv6.join(", ") || "none"} />
          </View>
        ) : (
          <EmptyState message="Press Resolve Localhost to run live OS DNS resolution." />
        )}
      </SectionCard>

      <SectionCard
        title="Network Diagnostics Report"
        subtitle={`Structured network snapshot (${rawJson().length} JSON chars)`}
        badge={`Snapshot #${props.sampleCount}`}
        badgeTone="accent"
      >
        <View class="flex-row gap-2 pb-1">
          <NavItem
            label="Summary"
            active={props.reportMode === "summary"}
            compact
            onPress={() => props.onReportModeChange("summary")}
          />
          <NavItem
            label="Raw JSON"
            active={props.reportMode === "json"}
            compact
            onPress={() => props.onReportModeChange("json")}
          />
        </View>
        <View class="rounded-lg border border-border bg-secondary/40 p-3">
          <Text class="text-[11px] font-mono text-foreground">{reportText()}</Text>
        </View>
      </SectionCard>
    </View>
  );
}

function App() {
  const activeTab = signal<TabId>("overview");
  const filterQuery = signal("");
  const autoRefresh = signal(false);
  const reportMode = signal<"summary" | "json">("summary");
  const sampleCount = signal(0);
  const status = signal("Initializing network stack telemetry...");
  const snapshot = signal<NetworkStackSnapshot | null>(null);
  const overrides = signal<ProxyOverrideInfo[]>([]);
  const localhostIps = signal<string[]>([]);

  const testUrl = signal("https://api.example.com/v1/status");
  const decision = signal<ProxyDecision | null>(null);
  const bypassed = signal(false);
  const ruleError = signal<string | null>(null);

  const dnsResult = signal<DnsResolveResult | null>(null);
  const dnsError = signal<string | null>(null);
  const dnsBusy = signal(false);

  let sampleSeq = 0;

  const refresh = () => {
    try {
      const next = NetCfg.snapshot();
      const activeOverrides = NetCfg.activeProxyOverrides();
      const localIps = NetCfg.lookupHosts("localhost");
      sampleSeq += 1;
      sampleCount.set(sampleSeq);
      snapshot.set(next);
      overrides.set(activeOverrides);
      localhostIps.set(localIps);
      status.set(
        `Snapshot #${sampleSeq} · ${next.proxy.enabled ? `proxy=${next.proxy.source}` : "direct"} · ${next.routes.length} routes · ${next.listeningPorts.length} sockets`,
      );
    } catch (err) {
      status.set(`Snapshot failed: ${formatError(err)}`);
    }
  };

  const evaluateUrl = (url: string) => {
    testUrl.set(url);
    try {
      decision.set(NetCfg.evaluateProxyRules(url, DEFAULT_RULES));
      bypassed.set(NetCfg.shouldBypass(url, DEFAULT_BYPASS_RULES));
      ruleError.set(null);
    } catch (err) {
      decision.set(null);
      bypassed.set(false);
      ruleError.set(formatError(err));
    }
  };

  const runDnsCheck = async () => {
    dnsBusy.set(true);
    dnsError.set(null);
    try {
      const res = await NetCfg.dnsResolve("localhost");
      dnsResult.set(res);
    } catch (err) {
      dnsError.set(formatError(err));
    } finally {
      dnsBusy.set(false);
    }
  };

  let refreshTimer: ReturnType<typeof setInterval> | undefined;

  const stopAutoRefresh = () => {
    if (refreshTimer !== undefined) {
      clearInterval(refreshTimer);
      refreshTimer = undefined;
    }
    autoRefresh.set(false);
  };

  const toggleAutoRefresh = () => {
    if (autoRefresh()) {
      stopAutoRefresh();
      return;
    }
    autoRefresh.set(true);
    refreshTimer = setInterval(() => {
      refresh();
    }, 3000);
  };

  cleanup(stopAutoRefresh);
  refresh();
  evaluateUrl("https://api.example.com/v1/status");

  const isCompact = computed(() => windowSize().width < (platform.desktop ? 720 : 900));

  const tabs = (snap: NetworkStackSnapshot | null): Array<{ id: TabId; label: string; count?: string }> => [
    { id: "overview", label: "Overview" },
    { id: "proxy", label: "System Proxy", count: snap?.proxy.enabled ? "ON" : "OFF" },
    { id: "rules", label: "PAC Rules", count: `${DEFAULT_RULES.length}` },
    { id: "stack", label: "Stack & Sockets", count: snap ? `${snap.routes.length}` : undefined },
    { id: "diagnostics", label: "Diagnostics" },
  ];

  const renderContent = () => {
    const snap = snapshot();
    const tab = activeTab();
    const q = filterQuery();
    const ov = overrides();
    const localIps = localhostIps();
    const url = testUrl();
    const dec = decision();
    const isBypassed = bypassed();
    const rErr = ruleError();
    const count = sampleCount();
    const dns = dnsResult();
    const dErr = dnsError();
    const dBusy = dnsBusy();
    const rMode = reportMode();
    if (!snap) {
      return <EmptyState message={status()} />;
    }
    switch (tab) {
      case "overview":
        return <OverviewTab snap={snap} overrides={ov} localhostIps={localIps} />;
      case "proxy":
        return <ProxyTab snap={snap} overrides={ov} filter={q} />;
      case "rules":
        return (
          <RulesTab
            url={url}
            onUrlChange={(next) => testUrl.set(next)}
            onEvaluate={evaluateUrl}
            decision={dec}
            bypassed={isBypassed}
            ruleError={rErr}
          />
        );
      case "stack":
        return <StackTab snap={snap} filter={q} />;
      case "diagnostics":
        return (
          <DiagnosticsTab
            snap={snap}
            sampleCount={count}
            dnsResult={dns}
            dnsError={dErr}
            dnsBusy={dBusy}
            onRunDns={() => {
              void runDnsCheck();
            }}
            reportMode={rMode}
            onReportModeChange={(next) => reportMode.set(next)}
          />
        );
    }
  };

  return (
    <View class="flex-1 bg-background">
      <View class="border-b border-border bg-card px-5 py-3.5 gap-3">
        <View class="flex-row flex-wrap items-center justify-between gap-2">
          <View class="gap-0.5 flex-1 min-w-[200px]">
            <Text class="text-lg font-semibold text-foreground">Network Control Center</Text>
            <Text class="text-xs text-muted-foreground">{status()}</Text>
          </View>
          <View class="flex-row flex-wrap items-center gap-2">
            <View
              role="button"
              onPress={toggleAutoRefresh}
              class={
                autoRefresh()
                  ? "rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5"
                  : "rounded-lg border border-border bg-secondary px-3 py-1.5"
              }
            >
              <Text
                class={
                  autoRefresh()
                    ? "text-xs font-medium text-emerald-600"
                    : "text-xs font-medium text-secondary-foreground"
                }
              >
                {autoRefresh() ? "Auto: ON (3s)" : "Auto: OFF"}
              </Text>
            </View>
            <View role="button" onPress={refresh} class="rounded-lg bg-primary px-3.5 py-1.5">
              <Text class="text-xs font-semibold text-primary-foreground">Refresh</Text>
            </View>
          </View>
        </View>

        <View class="flex-row items-center gap-2">
          <View class="flex-1">
            <Input
              testID="filter-input"
              value={filterQuery()}
              placeholder="Filter routes, sockets, hosts, bypass rules..."
              onChange={({ value }) => filterQuery.set(value)}
              class="h-8 rounded-lg border border-border bg-background px-3 text-xs text-foreground"
            />
          </View>
          {filterQuery().trim().length > 0 ? (
            <View
              role="button"
              onPress={() => filterQuery.set("")}
              class="rounded-lg border border-border bg-secondary px-2.5 py-1.5"
            >
              <Text class="text-xs text-secondary-foreground">Clear</Text>
            </View>
          ) : null}
        </View>
      </View>

      {isCompact() ? (
        <View class="flex-1">
          <View class="border-b border-border bg-card/60 px-4 py-2">
            <View class="flex-row flex-wrap gap-1.5">
              {tabs(snapshot()).map((item) => (
                <NavItem
                  label={item.label}
                  count={item.count}
                  active={activeTab() === item.id}
                  compact
                  onPress={() => activeTab.set(item.id)}
                />
              ))}
            </View>
          </View>
          <Scroll class="flex-1">
            <View class="p-4 pb-[env(safe-area-inset-bottom)]">{renderContent()}</View>
          </Scroll>
        </View>
      ) : (
        <View class="flex-1 flex-row">
          <View class="w-56 border-r border-border bg-card/50 p-3 gap-1.5">
            <Text class="px-2 pb-1 text-[11px] font-semibold text-muted-foreground">NETWORK STACK</Text>
            {tabs(snapshot()).map((item) => (
              <NavItem
                label={item.label}
                count={item.count}
                active={activeTab() === item.id}
                compact={false}
                onPress={() => activeTab.set(item.id)}
              />
            ))}
          </View>
          <Scroll class="flex-1">
            <View class="p-5">{renderContent()}</View>
          </Scroll>
        </View>
      )}
    </View>
  );
}

mount(() => (
  <Window id="main" title="nsh-netcfg Network Control Center" width={1024} height={720}>
    {App}
  </Window>
));
