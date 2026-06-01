// Assemble the `bottomline` Clash config from `bottomline.raw` plus
// declarative proxy-groups and ACL4SSR rulesets.
//
// Mapping is taken from ACL4SSR_Online_Full.ini:
// https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/config/ACL4SSR_Online_Full.ini
//
// Safety properties:
//   * Network and parsing happens before any write.
//   * Output is written atomically (tmp file + rename), so the existing
//     `bottomline` is never left half-written on error.
//   * Fetches retry on transient failures; any persistent failure aborts.
//   * Cross-checks: every rule group must be referenced by a proxy-group,
//     and every PROXY_GROUPS name that policies route to must exist.

import { rename, unlink } from "node:fs/promises";

const BASE = "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/";
const FETCH_RETRIES = 3;
const FETCH_TIMEOUT_MS = 30_000;

// [group, path] in the order they should appear in `rules:`
const RULESETS: ReadonlyArray<readonly [string, string]> = [
  ["🎯 全球直连", "Clash/LocalAreaNetwork.list"],
  ["🎯 全球直连", "Clash/UnBan.list"],
  ["🛑 广告拦截", "Clash/BanAD.list"],
  ["🍃 应用净化", "Clash/BanProgramAD.list"],
  ["📢 谷歌FCM", "Clash/Ruleset/GoogleFCM.list"],
  ["🎯 全球直连", "Clash/GoogleCN.list"],
  ["🎯 全球直连", "Clash/Ruleset/SteamCN.list"],
  ["Ⓜ️ 微软Bing", "Clash/Bing.list"],
  ["Ⓜ️ 微软云盘", "Clash/OneDrive.list"],
  ["Ⓜ️ 微软服务", "Clash/Microsoft.list"],
  ["🍎 苹果服务", "Clash/Apple.list"],
  ["📲 电报消息", "Clash/Telegram.list"],
  ["💬 Ai平台", "Clash/Ruleset/AI.list"],
  ["💬 Ai平台", "Clash/Ruleset/OpenAi.list"],
  ["🎶 网易音乐", "Clash/Ruleset/NetEaseMusic.list"],
  ["🎮 游戏平台", "Clash/Ruleset/Epic.list"],
  ["🎮 游戏平台", "Clash/Ruleset/Origin.list"],
  ["🎮 游戏平台", "Clash/Ruleset/Sony.list"],
  ["🎮 游戏平台", "Clash/Ruleset/Steam.list"],
  ["🎮 游戏平台", "Clash/Ruleset/Nintendo.list"],
  ["📹 油管视频", "Clash/Ruleset/YouTube.list"],
  ["🎥 奈飞视频", "Clash/Ruleset/Netflix.list"],
  ["📺 巴哈姆特", "Clash/Ruleset/Bahamut.list"],
  ["📺 哔哩哔哩", "Clash/Ruleset/BilibiliHMT.list"],
  ["📺 哔哩哔哩", "Clash/Ruleset/Bilibili.list"],
  ["🌏 国内媒体", "Clash/ChinaMedia.list"],
  ["🌍 国外媒体", "Clash/ProxyMedia.list"],
  ["🚀 节点选择", "Clash/ProxyGFWlist.list"],
  ["🎯 全球直连", "Clash/ChinaDomain.list"],
  ["🎯 全球直连", "Clash/ChinaCompanyIp.list"],
] as const;

// Hard-coded trailing rules from ACL4SSR_Online_Full.ini.
const TRAILING_RULES: ReadonlyArray<readonly [string, string]> = [
  ["GEOIP,CN", "🎯 全球直连"],
  ["MATCH", "🐟 漏网之鱼"],
];

// `PROXIES` expands to every proxy parsed from the raw template (in order).
// Any other string is emitted verbatim (DIRECT / REJECT / another group name).
const PROXIES = "__PROXIES__";

// Proxy group definitions. Order is preserved in output.
const PROXY_GROUPS: ReadonlyArray<{
  name: string;
  type: string;
  members: ReadonlyArray<string>;
}> = [
  { name: "🚀 节点选择", type: "select", members: [PROXIES] },
  { name: "📲 电报消息", type: "select", members: ["🚀 节点选择", "DIRECT"] },
  { name: "💬 Ai平台", type: "select", members: ["🚀 节点选择", "DIRECT"] },
  { name: "📹 油管视频", type: "select", members: ["🚀 节点选择", "DIRECT"] },
  { name: "🎥 奈飞视频", type: "select", members: ["🚀 节点选择", "DIRECT"] },
  { name: "📺 巴哈姆特", type: "select", members: ["🚀 节点选择", "DIRECT"] },
  { name: "📺 哔哩哔哩", type: "select", members: ["🚀 节点选择", "DIRECT"] },
  { name: "🌍 国外媒体", type: "select", members: ["🚀 节点选择", "DIRECT"] },
  { name: "🌏 国内媒体", type: "select", members: ["DIRECT", "🚀 节点选择"] },
  { name: "📢 谷歌FCM", type: "select", members: ["DIRECT", "🚀 节点选择"] },
  { name: "Ⓜ️ 微软Bing", type: "select", members: ["DIRECT", "🚀 节点选择"] },
  { name: "Ⓜ️ 微软云盘", type: "select", members: ["DIRECT", "🚀 节点选择"] },
  { name: "Ⓜ️ 微软服务", type: "select", members: ["DIRECT", "🚀 节点选择"] },
  { name: "🍎 苹果服务", type: "select", members: ["DIRECT", "🚀 节点选择"] },
  { name: "🎮 游戏平台", type: "select", members: ["DIRECT", "🚀 节点选择"] },
  { name: "🎶 网易音乐", type: "select", members: ["DIRECT", "🚀 节点选择"] },
  { name: "🎯 全球直连", type: "select", members: ["DIRECT", "🚀 节点选择"] },
  { name: "🛑 广告拦截", type: "select", members: ["REJECT", "DIRECT"] },
  { name: "🍃 应用净化", type: "select", members: ["REJECT", "DIRECT"] },
  { name: "🐟 漏网之鱼", type: "select", members: ["🚀 节点选择", "DIRECT"] },
] as const;

// Rule types that take an IP-ish payload and need `no-resolve`.
const NO_RESOLVE_TYPES = new Set([
  "IP-CIDR",
  "IP-CIDR6",
  "IP6-CIDR",
  "SRC-IP-CIDR",
]);

// Rule types supported by mihomo / Clash Meta. Anything outside this set is
// silently dropped — ACL4SSR lists include Surge-only types like URL-REGEX
// and USER-AGENT that mihomo rejects with "unsupported rule type".
// Reference: https://wiki.metacubex.one/config/rules/
const SUPPORTED_TYPES = new Set([
  "DOMAIN",
  "DOMAIN-SUFFIX",
  "DOMAIN-KEYWORD",
  "DOMAIN-REGEX",
  "DOMAIN-WILDCARD",
  "GEOSITE",
  "GEOIP",
  "IP-CIDR",
  "IP-CIDR6",
  "IP6-CIDR",
  "IP-SUFFIX",
  "IP-ASN",
  "SRC-IP-CIDR",
  "SRC-IP-SUFFIX",
  "SRC-IP-ASN",
  "SRC-PORT",
  "DST-PORT",
  "IN-PORT",
  "IN-TYPE",
  "IN-USER",
  "IN-NAME",
  "PROCESS-NAME",
  "PROCESS-PATH",
  "PROCESS-NAME-REGEX",
  "PROCESS-PATH-REGEX",
  "NETWORK",
  "UID",
  "AND",
  "OR",
  "NOT",
  "RULE-SET",
  "SUB-RULE",
  "MATCH",
]);

const BUILTIN_POLICIES = new Set(["DIRECT", "REJECT", "PASS"]);

// ---------------------------------------------------------------------------
// Config validation
// ---------------------------------------------------------------------------

function validateConfig(): void {
  const groupNames = new Set(PROXY_GROUPS.map((g) => g.name));

  // Every rule policy must resolve to a defined proxy-group.
  const policiesUsed = new Set<string>();
  for (const [group] of RULESETS) policiesUsed.add(group);
  for (const [, group] of TRAILING_RULES) policiesUsed.add(group);
  for (const p of policiesUsed) {
    if (!groupNames.has(p)) {
      throw new Error(`Rule policy "${p}" is not defined in PROXY_GROUPS.`);
    }
  }

  // Every group referenced by another group must exist (excluding builtins
  // and the PROXIES sentinel).
  for (const g of PROXY_GROUPS) {
    for (const m of g.members) {
      if (m === PROXIES) continue;
      if (BUILTIN_POLICIES.has(m)) continue;
      if (!groupNames.has(m)) {
        throw new Error(
          `Proxy-group "${g.name}" references unknown member "${m}".`
        );
      }
    }
  }

  // Detect duplicate group names.
  if (groupNames.size !== PROXY_GROUPS.length) {
    throw new Error("Duplicate proxy-group names detected in PROXY_GROUPS.");
  }
}

// ---------------------------------------------------------------------------
// Rule list parsing
// ---------------------------------------------------------------------------

function parseListLine(raw: string, group: string): string | null {
  const stripped = raw.replace(/^\uFEFF/, "").trim();
  if (!stripped) return null;
  if (
    stripped.startsWith("#") ||
    stripped.startsWith(";") ||
    stripped.startsWith("//")
  ) {
    return null;
  }

  const parts = stripped.split(",").map((p) => p.trim());
  if (parts.length < 2) return null;

  const type = parts[0]!.toUpperCase();
  const payload = parts[1]!;
  if (!type || !payload) return null;
  if (!SUPPORTED_TYPES.has(type)) return null;
  const extras = parts.slice(2).filter((p) => p.length > 0);

  const tail: string[] = [];
  for (const e of extras) {
    if (e.toLowerCase() === "no-resolve") continue;
    tail.push(e);
  }
  if (NO_RESOLVE_TYPES.has(type)) tail.push("no-resolve");

  return [type, payload, group, ...tail].join(",");
}

// ---------------------------------------------------------------------------
// Fetching
// ---------------------------------------------------------------------------

async function fetchWithRetry(url: string): Promise<string> {
  let lastErr: unknown;
  for (let attempt = 1; attempt <= FETCH_RETRIES; attempt++) {
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), FETCH_TIMEOUT_MS);
      try {
        const res = await fetch(url, { signal: ctrl.signal });
        if (!res.ok) {
          throw new Error(`HTTP ${res.status} ${res.statusText}`);
        }
        const body = await res.text();
        if (body.length === 0) {
          throw new Error("empty body");
        }
        return body;
      } finally {
        clearTimeout(timer);
      }
    } catch (err) {
      lastErr = err;
      const msg = err instanceof Error ? err.message : String(err);
      console.error(
        `  fetch attempt ${attempt}/${FETCH_RETRIES} failed for ${url}: ${msg}`
      );
      if (attempt < FETCH_RETRIES) {
        await new Promise((r) => setTimeout(r, 500 * attempt));
      }
    }
  }
  throw new Error(
    `Failed to fetch ${url} after ${FETCH_RETRIES} attempts: ${
      lastErr instanceof Error ? lastErr.message : String(lastErr)
    }`
  );
}

async function buildRules(): Promise<string[]> {
  const fetched = await Promise.all(
    RULESETS.map(async ([group, path]) => {
      const body = await fetchWithRetry(BASE + path);
      return { group, path, body };
    })
  );

  const seen = new Set<string>();
  const out: string[] = [];

  for (const { group, path, body } of fetched) {
    let added = 0;
    let parsed = 0;
    let skipped = 0;
    for (const line of body.split(/\r?\n/)) {
      const stripped = line.replace(/^\uFEFF/, "").trim();
      if (
        !stripped ||
        stripped.startsWith("#") ||
        stripped.startsWith(";") ||
        stripped.startsWith("//")
      ) {
        continue;
      }
      const rule = parseListLine(line, group);
      if (!rule) {
        skipped++;
        continue;
      }
      parsed++;
      if (seen.has(rule)) continue;
      seen.add(rule);
      out.push(`  - ${rule}`);
      added++;
    }
    if (parsed === 0 && skipped === 0) {
      throw new Error(
        `Ruleset ${path} had no content lines — refusing to write a likely-broken config.`
      );
    }
    console.error(
      `  ${path} -> +${added} (parsed ${parsed}, skipped ${skipped}) (${group})`
    );
  }

  for (const [head, group] of TRAILING_RULES) {
    const rule = `${head},${group}`;
    if (!seen.has(rule)) {
      out.push(`  - ${rule}`);
      seen.add(rule);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Template parsing / assembly
// ---------------------------------------------------------------------------

function parseProxyNames(template: string, sourcePath: string): string[] {
  const startIdx = template.search(/^proxies:\s*$/m);
  if (startIdx === -1) {
    throw new Error(`Could not find \`proxies:\` section in ${sourcePath}.`);
  }
  const after = template.slice(startIdx + "proxies:".length);
  // Stop at the next top-level YAML key.
  const endRel = after.search(/^[A-Za-z][\w-]*:/m);
  const block = endRel === -1 ? after : after.slice(0, endRel);

  const names: string[] = [];
  const seen = new Set<string>();
  const re = /^\s*-\s*name:\s*("([^"]+)"|'([^']+)'|(\S.*?))\s*$/gm;
  for (const m of block.matchAll(re)) {
    const name = m[2] ?? m[3] ?? m[4] ?? "";
    if (!name) continue;
    if (seen.has(name)) {
      throw new Error(`Duplicate proxy name "${name}" in ${sourcePath}.`);
    }
    seen.add(name);
    names.push(name);
  }

  if (names.length === 0) {
    throw new Error(`No proxies found in ${sourcePath}.`);
  }
  return names;
}

function buildProxyGroups(proxyNames: string[]): string[] {
  const lines: string[] = ["proxy-groups:"];
  for (const g of PROXY_GROUPS) {
    lines.push(`  - name: ${g.name}`);
    lines.push(`    type: ${g.type}`);
    lines.push(`    proxies:`);
    const expanded: string[] = [];
    for (const m of g.members) {
      if (m === PROXIES) expanded.push(...proxyNames);
      else expanded.push(m);
    }
    if (expanded.length === 0) {
      throw new Error(`Proxy-group "${g.name}" has no members after expansion.`);
    }
    for (const p of expanded) lines.push(`      - ${p}`);
  }
  return lines;
}

function validateAssembled(text: string): void {
  // Sanity: must contain each required top-level key.
  for (const key of ["proxies:", "proxy-groups:", "rules:"]) {
    if (!new RegExp(`^${key}\\s*$`, "m").test(text)) {
      throw new Error(`Assembled output missing \`${key}\` section.`);
    }
  }
  // No stray placeholders.
  if (text.includes(PROXIES)) {
    throw new Error("Assembled output still contains the PROXIES sentinel.");
  }
}

async function atomicWrite(path: string, data: string): Promise<void> {
  const tmp = `${path}.tmp-${process.pid}-${Date.now()}`;
  try {
    await Bun.write(tmp, data);
    await rename(tmp, path);
  } catch (err) {
    // Best-effort cleanup; ignore failures here.
    try {
      await unlink(tmp);
    } catch {}
    throw err;
  }
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

async function processSource(
  sourcePath: string,
  outPath: string,
  rules: string[]
): Promise<void> {
  const template = (await Bun.file(sourcePath).text()).replace(/\s+$/, "");

  const proxyNames = parseProxyNames(template, sourcePath);
  console.error(
    `  ${sourcePath}: ${proxyNames.length} proxies (${proxyNames.join(", ")})`
  );

  const proxyGroupLines = buildProxyGroups(proxyNames);

  const assembled =
    template +
    "\n" +
    proxyGroupLines.join("\n") +
    "\n" +
    "rules:\n" +
    rules.join("\n") +
    "\n";

  validateAssembled(assembled);

  await atomicWrite(outPath, assembled);
  console.error(`  ${sourcePath} -> ${outPath} (${assembled.length} bytes)`);
}

async function main(): Promise<void> {
  validateConfig();

  // Discover all *.raw templates in the current working directory.
  const glob = new Bun.Glob("*.raw");
  const sources: string[] = [];
  for (const f of glob.scanSync(".")) sources.push(f);
  sources.sort();

  if (sources.length === 0) {
    throw new Error("No *.raw template files found in current directory.");
  }
  console.error(`Found ${sources.length} template(s): ${sources.join(", ")}`);

  console.error("Fetching ACL4SSR rule lists...");
  const rules = await buildRules();
  console.error(`Total rules: ${rules.length}`);
  if (rules.length < 100) {
    throw new Error(
      `Only ${rules.length} rules assembled — refusing to write a likely-broken config.`
    );
  }

  // Process each template independently. A failure on one file does not
  // affect the others; failed outputs are left untouched on disk.
  const failures: { source: string; error: string }[] = [];
  for (const source of sources) {
    const out = source.slice(0, -".raw".length);
    if (!out || out === source) {
      failures.push({ source, error: "could not derive output filename" });
      continue;
    }
    try {
      await processSource(source, out, rules);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      failures.push({ source, error: msg });
      console.error(`  ${source}: FAILED — ${msg}`);
    }
  }

  if (failures.length > 0) {
    const summary = failures
      .map((f) => `  ${f.source}: ${f.error}`)
      .join("\n");
    throw new Error(
      `${failures.length} of ${sources.length} template(s) failed:\n${summary}`
    );
  }
}

try {
  await main();
} catch (err) {
  const msg = err instanceof Error ? err.message : String(err);
  console.error(`\nERROR: ${msg}`);
  console.error("Outputs for failed templates were NOT modified.");
  process.exit(1);
}
