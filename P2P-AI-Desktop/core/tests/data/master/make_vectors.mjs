// TEST-ONLY: makes the master-list test vectors (tests/master_list_vectors.rs) with the master registry's own signer
// (the private master repository, master/registry, built). Usage: node make_vectors.mjs <registry folder> <this folder>. Fixed seeds.
import { writeFileSync } from "node:fs";
const base = process.argv[2], out = process.argv[3];
const { GatewayKey } = await import(base + "/dist/protocol/src/index.js");
const { ListSigner, signOnlineCert } = await import(base + "/dist/registry/src/signed.js");
const seed = (b) => Buffer.alloc(32, b); // fixed TEST-ONLY seeds, never used anywhere else
const root = new GatewayKey(seed(1)), online = new GatewayKey(seed(2)), other = new GatewayKey(seed(3));
const now = 1800000000;
const signer = new ListSigner(online, signOnlineCert(root, online.publicKey, now - 86400, 90));
const items = [{ host: "stun1.example.org", port: 3478, operator: "project" }, { host: "203.0.113.7", port: 3479, operator: "volunteer" }];
writeFileSync(out + "/stuns-ok.json", JSON.stringify(signer.sign("stuns_list", items, now)));
writeFileSync(out + "/gateways-ok.json", JSON.stringify(signer.sign("gateways_list", [], now)));
// A unicode and escape-heavy host would be refused by the registry; this checks canonical bytes of odd strings.
writeFileSync(out + "/stuns-odd.json", JSON.stringify(signer.sign("stuns_list", [{ host: "x\u0001\"\\é/ ", port: 1, operator: "project" }], now)));
const otherSigner = new ListSigner(online, signOnlineCert(other, online.publicKey, now - 86400, 90));
writeFileSync(out + "/stuns-other-root.json", JSON.stringify(otherSigner.sign("stuns_list", items, now)));
writeFileSync(out + "/keys.json", JSON.stringify({ root_public_key: root.publicKey.toString("base64"), now }));
