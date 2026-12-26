"""Compile the gateway tests with one old behaviour put back at a time (go -overlay) and see which tests notice."""
import json, os, subprocess, sys, concurrent.futures as cf
G='/tmp/wt-wingw/P2P-AI-Gateways/Go/internal/gateway'
OUT='/tmp/wingw/mut'
def rep(file, *pairs):
    s=open(f'{G}/{file}',encoding='utf-8').read()
    for old,new in pairs:
        assert s.count(old)==1,(file,s.count(old),old[:70])
        s=s.replace(old,new)
    return {file:s}
M={
 'M01-node-listener-first':(rep('server.go',('	g.endRequests(ctx, srv) // before the node listener, over which attached nodes still send the last answers\n	endServer(ctx, asrv)\n	endServer(ctx, hsrv)\n','	endServer(ctx, asrv)\n	endServer(ctx, hsrv)\n	g.endRequests(ctx, srv)\n')),'TestStopLetsAttached'),
 'M02-connections-stay-open':(rep('server.go',('	_ = srv.Close() // SECURITY: see endServer\n','')),'TestStopRecordsTheRefund'),
 'M03-queue-lock-while-client-is-slow':(rep('bench_queue.go',('	body, e := readRawBody(w, r, limit)\n	if e != nil {\n		return e\n	}\n	r.Body = io.NopCloser(bytes.NewReader(body))\n	held := &heldAnswer{ResponseWriter: w}\n	if e := b.locked(func(now time.Time) *apiErr { return g.benchRoute(held, r, b, k, now) }); e != nil {\n		return e\n	}\n	held.send()\n	return nil\n','	_ = limit\n	return b.locked(func(now time.Time) *apiErr { return g.benchRoute(w, r, b, k, now) })\n'),('	"io"\n','')),'TestSlowClients'),
 'M04-no-wait-for-a-charge':(rep('server.go',('	if g.paying.running() > 0 {\n','	if false {\n')),'TestStopWaitsForA'),
 'M05-charges-begin-during-the-stop':(rep('server.go',('	g.paying.refuse()      // nobody is charged any more; a charge that has begun is waited for below\n','')),'TestStopWaitsForAPayment'),
 'M06-client-cancels-the-charge':(rep('pay_settle.go',('context.WithTimeout(context.WithoutCancel(parent), payFacilitatorTO)','context.WithTimeout(parent, payFacilitatorTO)')),'TestClientThatLeaves'),
 'M07-room-is-not-tested':(rep('pay_settle.go',('	return l.sound(roomFor(l.f, l.size, min(n, payLedgerRoomMax), payLedgerRoom))\n','	return nil\n')),'TestFullDiskCharges'),
 'M08-ledger-is-not-asked-before-the-quote':(rep('pay_settle.go',('	if err := g.pay.ledger.ready(0); err != nil {\n','	if err := error(nil); err != nil {\n')),'TestPaymentThatCannot|TestFullDisk'),
 'M09-foreign-lines-are-not-noticed':(rep('line_log.go',('	if st, err := f.Stat(); err == nil && st.Size() != size {\n','	if st, err := f.Stat(); false && err == nil {\n')),'TestAppendLineStops|TestBenchTwoGateways'),
 'M10-shared-copy-goes-on':(rep('bench_shared.go',('	if b.loadErr != nil {\n		return b.loadErr\n	}\n	for {\n','	for {\n')),'TestBenchSharedStops'),
 'M12-records-of-cut-off-requests-not-awaited':(rep('server.go',('	if n := g.requests.wait(stopRecords); n > 0 {\n','	if n := 0; n > 0 {\n')),'TestStopRecordsTheRefund'),
 'M13-shutdown-decides-over-http2':(rep('server.go',('	_ = srv.Shutdown(ctx)\n	if g.paying.running() > 0 {\n','	if srv.Shutdown(ctx) == nil {\n		return\n	}\n	if g.paying.running() > 0 {\n')),'TestStopWaitsForACharge'),
 'M14-records-of-the-other-gateway-not-read':(rep('pay_settle.go',('	if err = l.current(); err == nil && !ok {\n','	if err = l.down; err == nil && !ok {\n')),'TestTwoGatewaysShare'),
 'M15-no-lock-on-the-ledger':(rep('pay_settle.go',('	l.mu.Lock()\n	unlock, ok := filelock.Lock(l.f, l.patience)\n','	l.mu.Lock()\n	unlock, ok := func() {}, true\n')),'TestGatewaysOnOneLedger|TestLedgerWithoutItsTurn'),
 'M16-other-peoples-bytes-are-removed':(rep('line_log.go',('err != nil || !bytes.HasPrefix(line, tail)','err != nil')),'TestAppendLine|TestRoomFor'),
 'M17-quote-not-given-back':(rep('pay_settle.go',('		g.payQuotes.giveBack(q)\n		return PayReceipt{}, true, newErr(502, "payment check is unavailable','		return PayReceipt{}, true, newErr(502, "payment check is unavailable')),'TestPaymentMayBeSentAgain'),
 'M18-panic-is-not-recorded':(rep('server.go',('			defer func() { afterPay(jobErr) }()\n		}\n		jobErr = g.infer(w, r, k, c)\n','		}\n		jobErr = g.infer(w, r, k, c)\n		if afterPay != nil {\n			afterPay(jobErr)\n		}\n')),'TestPanicAfter'),
 'M19-one-body-limit-for-the-queue':(rep('bench_queue.go',('	limit := g.Cfg.MaxBodyBytes\n','	limit := int64(benchBodyMax)\n')),'TestBenchBodyLimits'),
 'M20-calibrations-have-the-general-limit':(rep('bench_queue.go',(' || p == "/v1/bench/calibrations" {',' {')),'TestBenchBodyLimits'),
 'M21-blank-lines-are-an-error':(rep('pay_settle.go',('		if len(bytes.TrimSpace(text)) > 0 { // a gateway','		if true { // a gateway')),'TestLedgerSkips'),
}
def one(name):
    files,tests=M[name]
    d=f'{OUT}/{name}'; os.makedirs(d,exist_ok=True)
    ov={}
    for f,s in files.items():
        open(f'{d}/{f}','w',encoding='utf-8').write(s); ov[f'{G}/{f}']=f'{d}/{f}'
    json.dump({'Replace':ov},open(f'{d}/overlay.json','w'))
    exe=f'{d}/t.test'
    b=subprocess.run(['go','test','-c','-vet=off','-overlay',f'{d}/overlay.json','-o',exe,'.'],cwd=G,capture_output=True,text=True)
    if b.returncode: return name,'BUILD FAILED '+b.stderr[-600:]
    try:
        r=subprocess.run([exe,'-test.run',tests,'-test.v','-test.timeout','40s'],cwd=G,capture_output=True,text=True,timeout=60)
        out=r.stdout+r.stderr
    except subprocess.TimeoutExpired as x:
        out=(x.stdout or b'').decode()+'\nTIMEOUT'
    os.remove(exe)
    open(f'{d}/out.txt','w').write(out)
    marks=[l.strip()[:200] for l in out.splitlines() if l.startswith('--- ') or '_test.go:' in l and 'pay ' not in l or l.startswith('panic:')]
    return name,'\n      '.join(marks[:6]) or out[-300:]
want=sys.argv[1:] or list(M)
with cf.ThreadPoolExecutor(3) as ex:
    for name,res in ex.map(one,want): print(name,'\n     ',res,flush=True)
