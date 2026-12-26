import { describe, expect, it } from "vitest";
import { computeUsableShare, LICENCE_PRESET_DOORS } from "@/lib/licence-presets";

const sampleCatalog = [
  { id: "qwen2.5:7b", licence: "apache-2.0" },
  { id: "phi4:14b", licence: "mit" },
  { id: "llama3.2:3b", licence: "llama3.2" },
  { id: "gemma3:12b", licence: "gemma" },
  { id: "qwen2.5:3b", licence: "qwen-research" },
  { id: "codestral:22b", licence: "mnpl-0.1" },
  { id: "mystery:1b", licence: "" },
];

describe("ADR-056 P3 ChooseALicense presets and live usable share", () => {
  it("provides the three ChooseALicense doors plus train and research presets", () => {
    const ids = LICENCE_PRESET_DOORS.map((d) => d.id);
    expect(ids).toContain("simple-permissive");
    expect(ids).toContain("community-commercial");
    expect(ids).toContain("copyleft-strict");
    expect(ids).toContain("train-outputs");
    expect(ids).toContain("research-nc");
  });

  it("computes accurate usable share for each door and never hosts MNPL or unknown", () => {
    const permissive = LICENCE_PRESET_DOORS.find((d) => d.id === "simple-permissive")!;
    const pShare = computeUsableShare(sampleCatalog, permissive.block);
    expect(pShare.usableIds).toEqual(["qwen2.5:7b", "phi4:14b"]);
    expect(pShare.pct).toBe(29);

    const community = LICENCE_PRESET_DOORS.find((d) => d.id === "community-commercial")!;
    const cShare = computeUsableShare(sampleCatalog, community.block);
    expect(cShare.usableIds).toEqual(["qwen2.5:7b", "phi4:14b", "llama3.2:3b", "gemma3:12b"]);
    expect(cShare.pct).toBe(57);

    const research = LICENCE_PRESET_DOORS.find((d) => d.id === "research-nc")!;
    const rShare = computeUsableShare(sampleCatalog, research.block);
    expect(rShare.usableIds).toEqual(["qwen2.5:7b", "phi4:14b", "llama3.2:3b", "gemma3:12b", "qwen2.5:3b"]);
    expect(rShare.usableIds).not.toContain("codestral:22b");
    expect(rShare.usableIds).not.toContain("mystery:1b");
  });

  it("the share-alike door takes copyleft models, and an empty accepted list takes none", () => {
    const door = LICENCE_PRESET_DOORS.find((d) => d.id === "copyleft-strict")!;
    const models = [...sampleCatalog, { id: "gpl:1b", licence: "gpl-3.0" }];
    expect(computeUsableShare(models, door.block).usableIds).toEqual(["qwen2.5:7b", "phi4:14b", "gpl:1b"]);
    expect(computeUsableShare(models, { required: ["commercial-allowed"], accepted: [], unknown: "stop" }).usable).toBe(0);
  });

  it("respects deny_use train and empty model lists safely", () => {
    const train = LICENCE_PRESET_DOORS.find((d) => d.id === "train-outputs")!;
    const tShare = computeUsableShare(sampleCatalog, train.block);
    expect(tShare.usableIds).toEqual(["qwen2.5:7b", "phi4:14b"]);

    const empty = computeUsableShare([], train.block);
    expect(empty).toEqual({ usable: 0, total: 0, pct: 0, usableIds: [] });
  });
});
