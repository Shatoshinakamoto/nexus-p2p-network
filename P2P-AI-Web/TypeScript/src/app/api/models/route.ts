import { authed, json } from "@/lib/http";
import { listModels } from "@/lib/network";
import { servingModelTags } from "@/lib/engine";
import { gatewayEnabled, gatewayModelDetails } from "@/lib/gateway";

export const GET = authed(async () => {
  if (gatewayEnabled()) {
    // Gateway mode: the model list is whatever the real nodes currently serve, with declared licence metadata.
    const items = await gatewayModelDetails();
    return json({ source: "gateway", models: items.map((m) => ({ id: m.id, tag: m.id, name: m.id, family: "gateway", params_b: 0, available: true, providers: m.providers, licence: m.licence })) });
  }
  const serving = new Set(servingModelTags());
  return json({ models: listModels().map((m) => ({ ...m, available: serving.has(m.tag) })) });
});
