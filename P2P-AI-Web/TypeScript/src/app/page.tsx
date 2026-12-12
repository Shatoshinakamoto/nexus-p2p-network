// Public landing page. Cluster names and minimum hardware come from the cluster catalog (the same rows the app and
// the support page use), so the numbers shown here follow what an admin configures instead of fixed text.
// SECURITY: catalog columns only (no peers, users or counts) for an unauthenticated visitor (CWE-200); React escapes
// all text (CWE-79); no inline scripts (nonce CSP, src/proxy.ts).
import Link from "next/link";
import { hardwareLine, listClusters } from "@/lib/network";

export default function Landing() {
  const clusters = listClusters();
  return (
    <main className="mx-auto max-w-4xl space-y-10 px-4 py-16">
      <header className="space-y-4 text-center">
        <h1 className="text-4xl font-bold">NEXUS P2P Network</h1>
        <p className="text-slate-300">Chat with open models served by a community-powered network. Contribute spare compute and help it grow.</p>
        <div className="flex justify-center gap-3">
          <Link href="/login" className="rounded-lg bg-indigo-500 px-4 py-2 font-medium hover:bg-indigo-400">Start chatting</Link>
          <Link href="/support" className="rounded-lg bg-white/10 px-4 py-2 font-medium hover:bg-white/20">Support the network</Link>
        </div>
      </header>
      <section aria-labelledby="clusters">
        <h2 id="clusters" className="mb-3 text-xl font-semibold">{clusters.length} clusters, one network</h2>
        <div className="grid gap-3 sm:grid-cols-2">
          {clusters.map((c) => (
            <div key={c.id} className="rounded-xl border border-white/10 bg-white/[0.03] p-4"><h3 className="font-medium">{c.name}</h3><p className="text-sm text-slate-400">{hardwareLine(c)}</p></div>
          ))}
        </div>
        <p className="mt-3 text-sm text-slate-400">Each request goes to machines that fit the model, and every machine serves at most two models.</p>
      </section>
      <section>
        <h2 className="mb-2 text-xl font-semibold">Join in three steps</h2>
        <ol className="list-decimal space-y-1 pl-6 text-slate-300">
          <li>Check what your machine needs and how it is protected on <Link href="/support" className="text-indigo-300 underline">Support the network</Link>.</li>
          <li>Set up the node with the details from the network operator, or with the one-time command from <em>Join the network</em> after you sign in.</li>
          <li>The operator approves your machine and it starts serving.</li>
        </ol>
      </section>
    </main>
  );
}
