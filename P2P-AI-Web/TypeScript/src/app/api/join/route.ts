import { z } from "zod";
import { all, audit } from "@/lib/db";
import { authed, json, readBody } from "@/lib/http";
import { randomToken, sha256 } from "@/lib/crypto";
import { createPendingPeer } from "@/lib/network";

// Any signed-in user can enroll a machine; it stays "pending" (serves nothing) until an admin approves it.
export const GET = authed(async (_req, ctx) =>
  json({ peers: all("SELECT id,name,admin_status,last_heartbeat_at,created_at FROM peers WHERE owner_id=? AND simulated=0 ORDER BY created_at DESC", ctx.id) }));

const schema = z.object({ label: z.string().trim().min(1).max(60) });
export const POST = authed(async (req, ctx) => {
  const b = await readBody(req, schema);
  const token = `p2p_peer_${randomToken(30)}`;
  const id = createPendingPeer(ctx.id, b.label, sha256(token));
  audit(ctx.id, "peer_enroll", id);
  const origin = new URL(req.url).origin;
  // The token is returned exactly once; only its SHA-256 is stored.
  return json({ peerId: id, token, command: `node scripts/peer-agent.mjs --gateway ${origin} --token ${token}` }, 201);
});
