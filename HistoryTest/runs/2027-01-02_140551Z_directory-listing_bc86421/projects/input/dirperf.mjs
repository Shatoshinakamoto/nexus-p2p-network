import {GatewayKey,signAdvert} from "../protocol/src/index.js";
import {Store} from "./src/store.js"; import {makeServer} from "./src/server.js";
const NOW=1800000100;
for (const n of [100,1000,5000]) {
  const s=new Store(5000,false,0,{maxPerOperator:0,maxOrchPerOperator:0},false);
  const texts=[]; for(let i=0;i<n;i++){const seed=Buffer.alloc(32,0);seed.writeUInt32BE(i+1,0);
    texts.push(signAdvert(new GatewayKey(seed),{endpoints:{api:"https://gw.example.org/",attach:"https://gw.example.org:8090/",probe:"https://gw.example.org/v1/probe"},node_gateway_id:"gw-"+i,node_public_key:"11".repeat(32),seq:1,issued_at:1800000000,expires_at:1800003600,enrollment:"open",offers_public:true,hub_url:"",hub_public_key:"",summary:{models:["m"],nodes:{private:0,trusted:0,public:1},region:"eu"},terms_url:"",contact:""}));}
  let t=performance.now(); let ok=0; for(const x of texts) ok+=s.publish(x,NOW).ok?1:0; const pub=(performance.now()-t)/n;
  const srv=makeServer(s,{now:()=>NOW,ratePerMin:1e9}); await new Promise(r=>srv.listen(0,"127.0.0.1",r));
  const u=`http://127.0.0.1:${srv.address().port}/v1/adverts`;
  let tag,len; const run=async(h)=>{const a=[];for(let i=0;i<60;i++){const t0=performance.now();const g=await fetch(u,{headers:h});const b=await g.arrayBuffer();a.push(performance.now()-t0);tag=g.headers.get("etag")??tag;if(b.byteLength)len=b.byteLength}a.sort((x,y)=>x-y);return a[30].toFixed(2)};
  const full=await run({}); const nm=await run({"if-none-match":tag});
  console.log({n,ok,publish_ms_each:pub.toFixed(3),get_full_p50_ms:full,get_304_p50_ms:nm,bytes:len});
  srv.close(); srv.closeAllConnections();
}
