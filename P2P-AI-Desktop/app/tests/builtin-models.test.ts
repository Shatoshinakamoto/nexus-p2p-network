import test from "node:test";
import assert from "node:assert/strict";
import { appendModelName, formatLocalModelOption, removeModelName } from "../src/builtinModels.ts";

test("formatLocalModelOption includes size and quantization when present", () => {
  assert.equal(formatLocalModelOption({ name: "qwen2.5:3b", parameter_size: "3.1B", quantization: "Q4_K_M" }), "qwen2.5:3b (3.1B, Q4_K_M)");
  assert.equal(formatLocalModelOption({ name: "llama3.2:1b", parameter_size: "", quantization: "" }), "llama3.2:1b");
});

test("appendModelName deduplicates and preserves order", () => {
  assert.equal(appendModelName("", "qwen2.5:3b"), "qwen2.5:3b");
  assert.equal(appendModelName("qwen2.5:3b", "llama3.2:1b"), "qwen2.5:3b, llama3.2:1b");
  assert.equal(appendModelName("qwen2.5:3b, llama3.2:1b", "qwen2.5:3b"), "qwen2.5:3b, llama3.2:1b");
  assert.equal(appendModelName("qwen2.5:3b", "  "), "qwen2.5:3b");
});

test("removeModelName removes exact match cleanly", () => {
  assert.equal(removeModelName("qwen2.5:3b, llama3.2:1b", "qwen2.5:3b"), "llama3.2:1b");
  assert.equal(removeModelName("qwen2.5:3b", "other"), "qwen2.5:3b");
});
