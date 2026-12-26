/** hosting.test.ts -- the pure logic of the "Storage and sites" page: limits in and out, wrong input, answers of p2phost. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { findings, fromDraft, fromLendDraft, lendingText, reports, reportText, siteName, size, toDraft, toLendDraft } from "../src/hosting.ts";
import type { HostingLimits, Lend } from "../src/ipc.ts";
import { pagesFor } from "../src/view.ts";

const key = "ab".repeat(32);
const limits: HostingLimits = {
  folders: [{ path: "/mnt/big", max_bytes: 100 * 2 ** 30 }], keep_free_bytes: 20 * 2 ** 30, upload_per_day_bytes: 0,
  upload_bytes_per_second: 2 ** 19, hours: ["mon-fri 18:00-08:00", "sat,sun 00:00-24:00"], owners: [{ key, max_bytes: 2 ** 29 }],
  relays: ["https://relay.example.org:443/pin/x"], hole_punching: false, show_sites: true,
};

test("saved limits survive the form unchanged", () => {
  const d = toDraft(limits);
  assert.equal(d.perSecondMib, "0.5");
  assert.deepEqual(fromDraft(d), { ok: true, limits });
});

test("wrong input is named and never saved", () => {
  const d = toDraft(limits);
  for (const [change, says] of [
    [{ folders: [] }, /at least one folder/], [{ folders: [{ path: "/a", gib: "x" }] }, /GiB of \/a/], [{ folders: [{ path: "/a", gib: "0" }] }, /GiB of/],
    [{ owners: [{ key: "abc", gib: "1" }] }, /64 characters/], [{ owners: [{ key, gib: "1" }, { key: key.toUpperCase(), gib: "1" }] }, /twice/],
    [{ keepFreeGib: "" }, /stay free/], [{ perDayGib: "-1" }, /per day/], [{ perSecondMib: "0.001" }, /speed/], [{ hours: "at night" }, /not a time/],
  ] as const) {
    const r = fromDraft({ ...d, ...change } as typeof d);
    assert.ok(!r.ok && says.test(r.error), JSON.stringify(change));
  }
  const none = fromDraft({ ...d, perDayGib: "", perSecondMib: "0", hours: "\n daily 01:00-06:00 \n" });
  assert.ok(none.ok && none.limits.upload_per_day_bytes === 0 && none.limits.hours.length === 1);
});

test("sizes and site names", () => {
  assert.equal(size(" 1,5 ", 1024), 1536);
  for (const t of ["1e9", "0x10", "", " ", "9999999999", "1.2.3"]) assert.equal(size(t, 1), null, t);
  assert.equal(siteName("C:\\Users\\me\\My Site_2\\"), "my-site-2");
  assert.equal(siteName("/home/me/ä/"), "");
  assert.equal(siteName("/x/" + "a-".repeat(60)).length, 63);
});

test("answers of p2phost in words", () => {
  const stopped = { ok: false, message: "m", data: { stopped: [{ file: "a.js", line: 3, kind: "key" }, 7] } };
  assert.deepEqual(findings(stopped), [{ file: "a.js", line: 3, kind: "key" }]);
  assert.deepEqual(findings({ ok: false, message: "m", data: null }), []);
  const r = reports({ ok: false, message: "", data: [{ provider: "aa", ok: false, error: "no answer" }, { provider: "bb", ok: true, asked: 16, good: 16 }, null] });
  assert.deepEqual(r.map(reportText), ["no answer", "16 of 16 blocks came back right"]);
  assert.equal(reportText({ provider: "a", ok: true, sent: 2 }), "up to date, 2 blocks sent");
});

test("every role has the page", () => {
  for (const role of ["node", "both", "gateway"] as const) assert.ok(pagesFor(role).some((p) => p.id === "hosting" && p.built));
});

const all: Lend = {
  format: "nexus-lend-limits-v1", paused: true, off: ["web"], hours: ["daily 01:00-06:00"], keep_free_bytes: 20 * 2 ** 30, storage_max_bytes: 0,
  upload_per_day_bytes: 2 ** 30, upload_bytes_per_second: 2 ** 20, max_jobs: 2, max_cpu_percent: 60, max_ram_percent: 0, max_gpu_percent: 50, own_gateways: ["gw-home"],
};

test("limits for everything survive the form, the pause too", () => {
  const d = toLendDraft(all);
  assert.deepEqual(fromLendDraft(d, all), { ok: true, limits: all });
  for (const [change, says] of [
    [{ cpu: "101" }, /processor/], [{ gpu: "-1" }, /graphics card/], [{ ram: "half" }, /memory/], [{ jobs: "2.5e3" }, /jobs/], [{ storageGib: "x" }, /fill/],
    [{ keepFreeGib: "x" }, /free/], [{ perDayGib: "x" }, /per day/], [{ perSecondMib: "0.001" }, /speed/], [{ hours: "never" }, /not a time/],
  ] as const) {
    const r = fromLendDraft({ ...d, ...change }, all);
    assert.ok(!r.ok && says.test(r.error), JSON.stringify(change));
  }
  const none = fromLendDraft({ ...d, cpu: "", jobs: "", own: " gw-a \n\n" }, all);
  assert.ok(none.ok && none.limits.max_cpu_percent === 0 && none.limits.max_jobs === 0 && none.limits.own_gateways[0] === "gw-a");
});

test("what is lent now, in one line", () => {
  assert.match(lendingText({ storage: "", web: "" }), /All kinds/);
  assert.match(lendingText({ storage: "", web: "service_off" }), /1 of 2/);
  assert.match(lendingText({ storage: "paused", web: "paused" }), /paused/);
  assert.match(lendingText({ storage: "outside_hours", web: "service_off" }), /Nothing/);
});
