import test from "node:test";
import assert from "node:assert/strict";
import { withDeadline } from "../scripts/lib/http.mjs";

test("a source that finishes in time is returned unchanged", async () => {
  const r = await withDeadline(async () => ({ ok: true, detail: "fine", data: 1 }), 500, "A");
  assert.deepEqual(r, { ok: true, detail: "fine", data: 1 });
});

test("a hung source is marked failed at the deadline", async () => {
  const r = await withDeadline(() => new Promise(() => {}), 30, "Hung source");
  assert.equal(r.ok, false);
  assert.match(r.detail, /Hung source did not finish/);
});

test("a source that throws is marked failed", async () => {
  const r = await withDeadline(async () => { throw new Error("boom"); }, 500, "B");
  assert.equal(r.ok, false);
  assert.equal(r.detail, "boom");
});
