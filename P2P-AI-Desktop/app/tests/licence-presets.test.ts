import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { computeUsableShare, LICENCE_PRESET_DOORS } from "../src/licencePresets.ts";

const models = [
  { id: "qwen2.5:7b", licence: "apache-2.0" },
  { id: "llama3.2:3b", licence: "llama3.2" },
  { id: "qwen2.5:3b", licence: "qwen-research" },
  { id: "codestral:22b", licence: "mnpl-0.1" },
];

describe("desktop ChooseALicense presets and usable share (ADR-056 P3)", () => {
  it("calculates usable share across doors and keeps MNPL excluded", () => {
    const simple = LICENCE_PRESET_DOORS.find((d) => d.id === "simple-permissive")!;
    assert.deepEqual(computeUsableShare(models, simple), { usable: 1, total: 4, pct: 25, usableIds: ["qwen2.5:7b"] });

    const comm = LICENCE_PRESET_DOORS.find((d) => d.id === "community-commercial")!;
    assert.deepEqual(computeUsableShare(models, comm), { usable: 2, total: 4, pct: 50, usableIds: ["qwen2.5:7b", "llama3.2:3b"] });

    const res = LICENCE_PRESET_DOORS.find((d) => d.id === "research-nc")!;
    assert.deepEqual(computeUsableShare(models, res), { usable: 3, total: 4, pct: 75, usableIds: ["qwen2.5:7b", "llama3.2:3b", "qwen2.5:3b"] });

    // Copyleft models count for the share-alike door; an empty accepted list takes no known licence.
    const open = LICENCE_PRESET_DOORS.find((d) => d.id === "copyleft-strict")!;
    assert.deepEqual(computeUsableShare([...models, { id: "gpl:1b", licence: "gpl-3.0" }], open).usableIds, ["qwen2.5:7b", "gpl:1b"]);
    assert.equal(computeUsableShare(models, { ...open, accepted: [] }).usable, 0);
  });
});
