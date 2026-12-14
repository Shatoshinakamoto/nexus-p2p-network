// First-boot seed: 4-cluster topology, model catalog, simulated demo peers, bootstrap admin.
import { all, get, run, uid, now } from "./db";
import { hashPassword } from "./crypto";
import { config } from "./config";
import { autoAssign, rebalanceClusters } from "./network";
import { logError } from "./log";

const CLUSTERS = [
  ["apex", "Apex Aggregator Cluster", "apex", "Rank 3 of the ladder: high-VRAM (64 GB+) peers that run 70B+ reasoning models and write the final answer from compressed lower-cluster digests.", 64, 0, 8, "least_loaded_vram", 1],
  ["gpu", "Standard GPU Shard Cluster", "gpu_standard", "Rank 2: 16-48 GB GPU pool for parallel map-phase reasoning, code synthesis and verification shards.", 16, 0, 12, "lowest_latency", 2],
  ["cpu", "CPU Edge and Context Cluster", "cpu_edge", "Rank 1: CPU-only peers for prompt pre-tokenisation, file parsing, context chunking and small-model shards.", 0, 8, 16, "round_robin", 3],
  ["dist", "Distributed Model Cluster", "distributed", "The 4th cluster: pools many small GPU/CPU peers as pipeline stages to host models and context windows no single peer can hold.", 8, 16, 24, "pipeline_balanced", 4],
] as const;

// tag, name, family, paramsB, quant, vram, ram, ctxK, tier, description
const MODELS = [
  ["llama3.2:1b", "Llama 3.2 1B", "llama", 1.2, "Q4_K_M", 1.3, 3, 128, "edge", "Tiny and fast. Good for routing, classification and CPU shards."],
  ["qwen2.5:3b", "Qwen 2.5 3B", "qwen", 3, "Q4_K_M", 3, 6, 32, "edge", "Small multilingual model that runs well on CPUs. Qwen Research licence: non-commercial only (ADR-056 L-F1); the 7B is Apache-2.0."],
  ["llama3.1:8b", "Llama 3.1 8B", "llama", 8, "Q4_K_M", 6, 12, 128, "standard", "Great all-rounder for chat on consumer GPUs."],
  ["qwen2.5-coder:14b", "Qwen 2.5 Coder 14B", "qwen", 14, "Q4_K_M", 11, 20, 32, "standard", "Code generation and review."],
  ["mistral-small:24b", "Mistral Small 24B", "mistral", 24, "Q4_K_M", 16, 32, 32, "standard", "Strong reasoning on a single 16-24 GB GPU."],
  ["qwen2.5:32b", "Qwen 2.5 32B", "qwen", 32, "Q4_K_M", 22, 40, 32, "heavy", "High quality; needs a 24 GB+ GPU."],
  ["llama3.3:70b", "Llama 3.3 70B", "llama", 70, "Q4_K_M", 44, 80, 128, "heavy", "Apex-class reasoning and synthesis."],
  ["llama3.1:405b", "Llama 3.1 405B", "llama", 405, "Q4_K_M", 240, 400, 128, "frontier", "Frontier model served only by the pooled Distributed cluster."],
] as const;

// name, region, kind, gpu, vram, cpu, cores, ram, os, bandwidth
const PEERS = [
  ["apex-a100-1", "us-east", "gpu", "NVIDIA A100 80GB", 80, "EPYC 7742", 64, 512, "ubuntu-24.04", 10000],
  ["apex-h100-2", "eu-west", "gpu", "NVIDIA H100 94GB", 94, "EPYC 9454", 48, 512, "ubuntu-24.04", 10000],
  ["gpu-4090-1", "us-west", "gpu", "NVIDIA RTX 4090 24GB", 24, "Ryzen 9 7950X", 16, 64, "windows-11", 1000],
  ["gpu-3090-2", "eu-central", "gpu", "NVIDIA RTX 3090 24GB", 24, "Core i9-12900K", 16, 64, "ubuntu-22.04", 1000],
  ["gpu-4080-3", "ap-south", "gpu", "NVIDIA RTX 4080 16GB", 16, "Ryzen 7 7800X3D", 8, 32, "windows-11", 500],
  ["gpu-4070ti-4", "us-east", "gpu", "NVIDIA RTX 4070 Ti 16GB", 16, "Core i7-13700K", 16, 32, "ubuntu-24.04", 500],
  ["pool-3060-1", "us-central", "gpu", "NVIDIA RTX 3060 12GB", 12, "Ryzen 5 5600", 6, 32, "ubuntu-22.04", 300],
  ["pool-3070-2", "eu-north", "gpu", "NVIDIA RTX 3070 8GB", 8, "Core i5-12400", 6, 16, "windows-10", 300],
  ["pool-m2-3", "us-west", "gpu", "Apple M2 Max (unified)", 24, "Apple M2 Max", 12, 32, "macos-14", 300],
  ["cpu-7950x-1", "us-east", "cpu", "", 0, "Ryzen 9 7950X", 16, 64, "ubuntu-24.04", 1000],
  ["cpu-xeon-2", "eu-west", "cpu", "", 0, "Xeon Gold 6248R", 24, 128, "rhel-9", 1000],
  ["cpu-5600-3", "ap-east", "cpu", "", 0, "Ryzen 5 5600", 6, 32, "debian-12", 200],
] as const;

export function seedIfEmpty() {
  if (!get("SELECT 1 FROM clusters LIMIT 1")) {
    for (const c of CLUSTERS) run("INSERT INTO clusters(id,name,tier,description,min_vram_gb,min_ram_gb,max_peers,routing,rank) VALUES(?,?,?,?,?,?,?,?,?)", ...c);
    for (const m of MODELS) run("INSERT INTO models(id,tag,name,family,params_b,quantization,vram_gb,ram_gb,context_k,tier,description) VALUES(?,?,?,?,?,?,?,?,?,?,?)", uid(), ...m);
    if (config.simulatePeers) {
      for (const p of PEERS) {
        run(
          "INSERT INTO peers(id,name,region,kind,gpu_name,vram_gb,cpu_name,cpu_cores,ram_gb,os,bandwidth_mbps,admin_status,load_pct,temperature_c,last_heartbeat_at,simulated,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,'active',?,?,?,1,?)",
          uid(), p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[9], 10 + Math.floor(Math.random() * 40), 45, now(), now(),
        );
      }
      rebalanceClusters();
      for (const p of all<{ id: string }>("SELECT id FROM peers")) {
        try { autoAssign(p.id); } catch { /* nothing fits */ }
      }
    }
  }
  bootstrapAdmin();
}

export const MIN_BOOTSTRAP_PASSWORD = 12;
const PLACEHOLDER_PASSWORDS = new Set(["change-me-to-a-long-passphrase", "admin-change-me-now"]);

/**
 * One-time bootstrap admin. Runs only when ADMIN_EMAIL + ADMIN_PASSWORD are set explicitly AND no admin
 * exists yet, so it can never add a second admin, reset a password, or promote an existing account.
 * Returns true if an admin was created. SECURITY: CWE-798/CWE-269, ASVS V2.1, NIST IA-5.
 */
export function bootstrapAdmin(email = config.adminEmail, password = config.adminPassword): boolean {
  if (!email || !password) return false;
  if (get("SELECT 1 FROM users WHERE role='admin' LIMIT 1")) return false;
  if (password.length < MIN_BOOTSTRAP_PASSWORD || PLACEHOLDER_PASSWORDS.has(password)) {
    logError("[bootstrap] ADMIN_PASSWORD is too short or a documented placeholder; bootstrap admin NOT created.");
    return false;
  }
  if (get("SELECT 1 FROM users WHERE email=?", email)) return false; // never touch an existing account
  const id = uid();
  run("INSERT INTO users(id,email,name,role,password_hash,created_at) VALUES(?,?,?,?,?,?)", id, email, "Administrator", "admin", hashPassword(password), now());
  run("INSERT INTO audit_log(id,at,actor,action,detail) VALUES(?,?,?,?,?)", uid(), now(), null, "bootstrap_admin", id);
  return true;
}
