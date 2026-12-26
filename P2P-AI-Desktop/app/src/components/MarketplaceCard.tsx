/**
 * components/MarketplaceCard.tsx -- A10.3/A10.7: Picker-first preview of the 20 verified decentralized
 * service primitives with license class badges, copyleft isolation warnings, and mandatory human
 * consent confirmation for avatar/dubbing workers (UNX-ETH-02).
 *
 * Security: renders plain React text only (CWE-79); selection is informational only until gateway dispatch.
 */
import { useMemo, useState } from "react";
import {
  A10_MARKETPLACE_SERVICES,
  authorizeMarketplaceSelection,
  filterMarketplaceServices,
} from "../marketplaceCatalog.ts";
import { Badge, Checkbox, Field, Panel, Select, TextInput } from "./ui/index.tsx";

const CATEGORIES = ["all", ...Array.from(new Set(A10_MARKETPLACE_SERVICES.map((s) => s.category))).sort()];

export function MarketplaceCard() {
  const [category, setCategory] = useState("all");
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState(A10_MARKETPLACE_SERVICES[0].id);
  const [isolatedWorker, setIsolatedWorker] = useState(true);
  const [consentApproved, setConsentApproved] = useState(false);

  const visible = useMemo(() => filterMarketplaceServices(category, query), [category, query]);
  const auth = useMemo(
    () => authorizeMarketplaceSelection(selectedId, isolatedWorker, consentApproved),
    [selectedId, isolatedWorker, consentApproved],
  );

  return (
    <Panel
      title="Service marketplace catalog (20 A-10 primitives)"
      note="Browse open-license decentralized service primitives, their isolation boundary, and required consent gates. Copyleft references (ComfyUI, SearXNG) stay strictly inside isolated workers."
    >
      <div className="grid gap-3 md:grid-cols-3">
        <Field label="Category">
          <Select value={category} onChange={(e) => setCategory(e.target.value)}>
            {CATEGORIES.map((c) => <option key={c} value={c}>{c}</option>)}
          </Select>
        </Field>
        <Field label="Search" hint="Filter by service name or open reference.">
          <TextInput value={query} placeholder="e.g. sandbox, duckdb, qemu" onChange={(e) => setQuery(e.target.value)} />
        </Field>
        <Field label={`Service (${visible.length} shown)`}>
          <Select value={selectedId} onChange={(e) => setSelectedId(e.target.value)}>
            {visible.map((s) => <option key={s.id} value={s.id}>{s.label} ({s.sandboxBackend})</option>)}
          </Select>
        </Field>
      </div>
      <div className="flex flex-wrap gap-4">
        <Checkbox label="Run in isolated worker boundary" hint="Required for GPL-3.0 / AGPL-3.0 references." checked={isolatedWorker} onChange={setIsolatedWorker} />
        <Checkbox label="Human consent approved (UNX-ETH-02)" hint="Required before dispatching voice/avatar cloning." checked={consentApproved} onChange={setConsentApproved} />
      </div>
      <div className="flex flex-wrap items-center gap-2 text-[13px]" aria-live="polite">
        {auth.ok ? (
          <>
            <Badge round tone="ok">{auth.service.licenseClass}</Badge>
            <Badge round tone="info">{auth.service.sandboxBackend}</Badge>
            <span className="text-muted">{auth.service.referenceOpen} · Ready for dispatch policy check</span>
          </>
        ) : (
          <>
            <Badge round tone="warn">Blocked</Badge>
            <span className="text-muted">{auth.error}</span>
          </>
        )}
      </div>
    </Panel>
  );
}
