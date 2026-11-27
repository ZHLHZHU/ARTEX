import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { registerHooks } from "node:module";
import test from "node:test";
import { fileURLToPath } from "node:url";

// Match Next's extensionless TS imports when running these pure helpers in Node.
registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.startsWith(".") && context.parentURL?.endsWith(".ts")) {
      const url = new URL(`${specifier}.ts`, context.parentURL);
      if (existsSync(fileURLToPath(url))) return nextResolve(url.href, context);
    }
    return nextResolve(specifier, context);
  },
});
const { buildFindingReportMarkdown, collectFindingReport, findingReportFilename } = await import(
  "./finding-report-export.ts"
);

const finding = {
  id: "f-17",
  name: "内网域控 DC01 完全控制",
  vulnclass: "Domain Compromise",
  severity: "critical",
  status: "confirmed",
  summary: "摘要第一行\n第二行",
  evidence: "whoami\n```\nSYSTEM\n````",
  report:
    "## 漏洞概述\n原始报告\n\n### 发现过程\n\n先验证登录，再通过 psexec 确认 SYSTEM 权限。\n\n### 复现步骤\n\n```sh\nwhoami\n```",
  ts: "2026-07-26T08:20:00+08:00",
  assets: [{ id: "a-1", type: "ip", label: "10.10.10.10" }],
  task_id: "t-1",
  task_description: "内部渗透",
};
const binding = {
  id: "901",
  finding_id: "f-17",
  snapshot_id: "s-1",
  role: "proof",
  note: "以 svc_deploy 登录域控",
  position: 1,
  created_at: finding.ts,
  snapshot: {
    id: "s-1",
    source_traffic_id: "t-901",
    captured_at: 1785029280,
    url: "https://10.10.10.10:445/psexec",
    method: "POST",
    status: 200,
    req_head: "POST /psexec HTTP/1.1\r\nHost: 10.10.10.10",
    resp_head: "HTTP/1.1 200 OK",
    req_len: 3,
    resp_len: 6,
  },
};
const preview = (content, extra = {}) => ({
  content,
  offset: 0,
  total: content.length,
  next_offset: content.length,
  truncated: false,
  binary: false,
  ...extra,
});
const packet = { binding, request: preview("req"), response: preview("SYSTEM") };
const traffic = { finding_id: "f-17", version: 2, report_version: 2, bindings: [binding] };
const data = () => structuredClone({ finding, traffic, packets: [packet], retests: [] });
const pageUrl = "https://artex.example/function/findings/detail?id=f-17&context_task=t-2";
const source = (overrides = {}) => ({
  getFinding: async () => structuredClone(finding),
  findingTraffic: async () => structuredClone(traffic),
  findingTrafficDetail: async () => structuredClone(packet),
  findingTrafficBody: async () => {
    throw new Error("unexpected continuation");
  },
  findingRetests: async () => [],
  ...overrides,
});

test("exports source link, overview and unmodified detailed Markdown without graph sections", () => {
  const markdown = buildFindingReportMarkdown(data(), pageUrl, new Date("2026-11-09T08:00:00Z"));
  assert.ok(markdown.startsWith(`[查看在线报告](<${pageUrl}>)`));
  const sections = [
    "## 概览",
    "### 摘要",
    "### 证据 / PoC",
    "### 关联流量",
    "## 详细报告",
    "## 状态与资产",
    "## 漏洞复测",
  ];
  for (let i = 1; i < sections.length; i++)
    assert.ok(markdown.indexOf(sections[i - 1]) < markdown.indexOf(sections[i]));
  for (const content of [
    "POST /psexec HTTP/1.1",
    "HTTP/1.1 200 OK",
    "SYSTEM",
    "严重",
    "已确认",
    "10\\.10\\.10\\.10",
    "暂无复测记录。",
    finding.report,
  ])
    assert.ok(markdown.includes(content), content);
  assert.doesNotMatch(markdown, /## 链路图|### 链路节点说明|```mermaid|flowchart LR/);
  assert.ok(
    markdown.includes(`\n\n\`\`\`\`\`text\n${finding.evidence}\n\`\`\`\`\``),
    "embedded fences must not terminate evidence block",
  );
});

test("empty sections are explicit and a missing task is exportable", () => {
  const value = data();
  value.finding = {
    ...finding,
    name: "",
    summary: "",
    evidence: "",
    report: "",
    assets: [],
    task_id: undefined,
    task_description: undefined,
  };
  value.traffic.bindings = [];
  value.packets = [];
  const markdown = buildFindingReportMarkdown(value, pageUrl);
  for (const phrase of [
    "# Domain Compromise",
    "（无摘要）",
    "（无证据）",
    "暂无关联流量",
    "暂无详细报告",
    "任务已删除",
    "无关联资产",
  ])
    assert.ok(markdown.includes(phrase), phrase);
});

test("marks stale reports and preserves read-only source context", () => {
  const value = data();
  value.traffic.report_version = 1;
  value.finding.inherited = true;
  value.finding.source_task_id = "source-task";
  const markdown = buildFindingReportMarkdown(value, pageUrl);
  assert.ok(markdown.includes("详细报告待更新"));
  assert.ok(markdown.includes("source\\-task（只读）"));
  assert.ok(markdown.includes("context_task=t-2"));
});

test("exports the saved discovery process without lineage requests and forwards task context", async () => {
  const calls = [];
  const api = source({
    findingLineage: async () => {
      throw new Error("lineage must not be requested during export");
    },
  });
  for (const [method, fn] of Object.entries(api))
    api[method] = async (...args) => {
      calls.push([method, ...args]);
      return fn(...args);
    };
  const result = await collectFindingReport(api, "f-17", "t-2");
  assert.deepEqual(result, data());
  assert.ok(calls.some((call) => JSON.stringify(call) === '["getFinding","f-17","t-2"]'));
  assert.ok(calls.some((call) => JSON.stringify(call) === '["findingTraffic","f-17","t-2"]'));
  assert.ok(calls.some((call) => JSON.stringify(call) === '["findingTrafficDetail","f-17","901","t-2"]'));
  assert.ok(!calls.some(([method]) => method === "findingLineage"));
  const markdown = buildFindingReportMarkdown(result, pageUrl);
  assert.ok(markdown.includes(finding.report));
  assert.ok(markdown.includes("### 发现过程"));
});

test("fetches continuation pages rather than silently exporting only the 8 KiB preview", async () => {
  const first = preview("first", { next_offset: 5, total: 15, truncated: true });
  const calls = [];
  const result = await collectFindingReport(
    source({
      findingTrafficDetail: async () => ({ ...packet, response: first }),
      findingTrafficBody: async (...args) => {
        calls.push(args);
        return args[3] === 5
          ? preview(" next", { offset: 5, next_offset: 10, total: 15, truncated: true })
          : preview(" last", { offset: 10, next_offset: 15, total: 15 });
      },
    }),
    "f-17",
    "t-2",
  );
  assert.equal(result.packets[0].response.content, "first next last");
  assert.deepEqual(calls, [
    ["f-17", "901", "response", 5, "t-2"],
    ["f-17", "901", "response", 10, "t-2"],
  ]);
});

test("fails rather than saving incomplete output when a required API read fails", async () => {
  for (const method of ["getFinding", "findingTraffic", "findingRetests", "findingTrafficDetail"]) {
    await assert.rejects(
      collectFindingReport(
        source({
          [method]: async () => {
            throw new Error(`${method} unavailable`);
          },
        }),
        "f-17",
      ),
      new RegExp(`${method} unavailable`),
    );
  }
  await assert.rejects(
    collectFindingReport(
      source({
        findingTrafficDetail: async () => ({
          ...packet,
          response: preview("first", { next_offset: 5, total: 15, truncated: true }),
        }),
        findingTrafficBody: async () => {
          throw new Error("body unavailable");
        },
      }),
      "f-17",
    ),
    /body unavailable/,
  );
});

test("rejects non-advancing body pagination to avoid an infinite export", async () => {
  const first = preview("first", { next_offset: 5, total: 15, truncated: true });
  await assert.rejects(
    collectFindingReport(
      source({
        findingTrafficDetail: async () => ({ ...packet, response: first }),
        findingTrafficBody: async () => preview("", { offset: 5, next_offset: 5, total: 15, truncated: true }),
      }),
      "f-17",
    ),
    /正文分页异常/,
  );
});

test("caps huge traffic bodies, identifies binary evidence, and explains omissions", async () => {
  let reads = 0;
  const result = await collectFindingReport(
    source({
      findingTrafficDetail: async () => ({
        ...packet,
        request: preview("binary", { total: 500, binary: true, truncated: true }),
        response: preview("huge", { next_offset: 1024 * 1024, total: 2000000, truncated: true }),
      }),
      findingTrafficBody: async () => {
        reads++;
        throw new Error("must not fetch binary or already-capped bodies");
      },
    }),
    "f-17",
  );
  assert.equal(reads, 0);
  const markdown = buildFindingReportMarkdown(result, pageUrl);
  assert.ok(markdown.includes("二进制正文，500 字节"));
  assert.ok(markdown.includes("1 MiB 导出上限"));
  assert.ok(markdown.includes("1048576 / 2000000"));
});

test("keeps bound traffic in server order", async () => {
  const second = { ...binding, id: "902", position: 2 };
  const result = await collectFindingReport(
    source({
      findingTraffic: async () => ({ ...traffic, bindings: [second, binding] }),
      findingTrafficDetail: async (_id, bindingId) => ({
        ...packet,
        binding: bindingId === second.id ? second : binding,
      }),
    }),
    "f-17",
  );
  assert.deepEqual(
    result.packets.map((p) => p.binding.id),
    ["902", "901"],
  );
});

test("includes retest verdict, notes and evidence", () => {
  const value = data();
  value.retests = [
    {
      id: 1,
      status: "completed",
      verdict: "fixed",
      created_at: finding.ts,
      finished_at: finding.ts,
      notes: "验证修复",
      summary: "访问已拒绝",
      evidence: "HTTP 403",
      error: "",
    },
  ];
  const markdown = buildFindingReportMarkdown(value, pageUrl);
  for (const phrase of ["复测 #1", "结论：已修复", "验证修复", "访问已拒绝", "HTTP 403"])
    assert.ok(markdown.includes(phrase));
});

test("generates a safe, bounded Unicode filename", () => {
  const filename = findingReportFilename({ ...finding, name: `报告/\\:*?"<>|\n危险\u0000${"长".repeat(150)}` });
  assert.ok(filename.startsWith("ARTEX-f-17-报告"));
  assert.ok(filename.endsWith(".md"));
  assert.doesNotMatch(filename, /[<>:"/\\|?*\p{Cc}]/u);
  assert.ok(Array.from(filename).length < 100);
});

test("uses archived headers from detail, not the redacted list snapshot", async () => {
  const summaryBinding = { ...binding, snapshot: { ...binding.snapshot, req_head: "", resp_head: "" } };
  const result = await collectFindingReport(
    source({
      findingTraffic: async () => ({ ...traffic, bindings: [summaryBinding] }),
    }),
    "f-17",
  );
  const markdown = buildFindingReportMarkdown(result, pageUrl);
  assert.ok(markdown.includes("POST /psexec HTTP/1.1"));
  assert.ok(markdown.includes("Host: 10.10.10.10"));
  assert.ok(markdown.includes("HTTP/1.1 200 OK"));
});

test("exports the real demo saved report without requesting lineage", async () => {
  const { mockHandle } = await import("./mock/handler.ts");
  const requests = [];
  const read = (suffix) => {
    requests.push(suffix);
    return mockHandle("GET", `/exploration/findings/f-17${suffix}`);
  };
  const result = await collectFindingReport(
    {
      getFinding: () => read(""),
      findingTraffic: () => read("/traffic"),
      findingTrafficDetail: (_id, bindingId) => read(`/traffic/${bindingId}`),
      findingTrafficBody: (_id, bindingId, side, offset) =>
        read(`/traffic/${bindingId}/body?side=${side}&offset=${offset}`),
      findingRetests: async () => (await read("/retests")).retests,
    },
    "f-17",
  );
  assert.ok(!requests.some((suffix) => suffix.includes("lineage")));
  const markdown = buildFindingReportMarkdown(result, pageUrl);
  assert.doesNotMatch(markdown, /## 链路图|### 链路节点说明|```mermaid|flowchart LR/);
  assert.ok(markdown.includes(result.finding.report));
  assert.ok(markdown.includes("DC01"));
  assert.ok(markdown.includes("psexec"));
  assert.ok(markdown.includes("Got SYSTEM on DC01"));
  assert.ok(markdown.includes("修复建议"));
});
