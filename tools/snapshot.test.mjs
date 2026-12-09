import {test} from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {webcrypto} from "node:crypto";
import vm from "node:vm";
import {seal} from "./crypto.mjs";
import {bounds,minimized,openPrevious,prepareHistory} from "./publish.mjs";
const html=readFileSync("web/index.html","utf8");
const scripts=[...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m=>m[1]);
const ctx=vm.createContext({crypto:webcrypto,atob,TextEncoder,TextDecoder,Uint8Array});
for(const s of scripts)new vm.Script(s);
vm.runInContext(scripts.find(s=>s.includes("async function decryptCalendarSnapshot")),ctx);
const decrypt=(obj,pass)=>ctx.decryptCalendarSnapshot(obj,pass);
const pass="synthetic-test-key-123";
const payload={published:"2026-12-06T15:00:00Z",windowStart:"2026-12-04",windowEnd:"2027-01-03",events:[{title:"合成テスト",start:"2026-12-07",end:"2026-12-08",allDay:true,color:"#315e91"}]};
test("Node ciphertext decrypts with the browser's actual Web Crypto implementation",async()=>{
 const e=seal(payload,pass);
 assert.deepEqual(JSON.parse(JSON.stringify(await decrypt(e,pass))),payload);
 assert.ok(!JSON.stringify(e).includes("合成テスト"));
 const other=seal(payload,pass);assert.notEqual(e.salt,other.salt);assert.notEqual(e.iv,other.iv);assert.notEqual(e.ciphertext,other.ciphertext);
});
test("wrong key and ciphertext tampering are rejected",async()=>{
 const e=seal(payload,pass);
 await assert.rejects(decrypt(e,"wrong-test-key-456"));
 const bad=Buffer.from(e.ciphertext,"base64");bad[0]^=1;
 await assert.rejects(decrypt({...e,ciphertext:bad.toString("base64")},pass));
});
test("title-only calendar data and safe color wiring",()=>{
 const e={summary:"非公開の会議",visibility:"private",id:"private",location:"private",description:"private",attendees:["private"],start:{date:"2026-12-07"},end:{date:"2026-12-08"}};
 assert.deepEqual(minimized(e,"#315e91"),{title:"非公開の会議",allDay:true,start:"2026-12-07",end:"2026-12-08",color:"#315e91"});
 assert.equal(minimized({...e,status:"cancelled"},"#315e91"),null);
 assert.match(html,/setProperty\('--event-color',safeColor\(e.color\)\)/);
 assert.doesNotMatch(html,/google\.script\.run/);
});

const blue="#315e91";
const evt=(title,start,end,allDay=true)=>({title,start,end,allDay,color:blue});
const first=bounds(new Date("2026-12-09T00:01:00+09:00"));
const next=bounds(new Date("2026-12-10T00:01:00+09:00"));
const prior={published:"2026-12-09T03:00:00Z",windowStart:"2026-12-02",windowEnd:"2027-01-09",scopeTag:"scope-a",events:[
 evt("finished","2026-12-02","2026-12-03"),
 evt("overlaps","2026-12-02","2026-12-04"),
 evt("exact boundary","2026-12-02T23:55:00+09:00","2026-12-02T15:00:00Z",false),
 evt("recent","2026-12-04","2026-12-05")
]};
test("preserves earlier days after midnight in Japan; refreshes the overlapping and future slice",()=>{
 assert.equal(first.start,"2026-12-01T15:00:00.000Z");
 assert.equal(next.start,"2026-12-02T15:00:00.000Z");
 const plan=prepareHistory(openPrevious(seal(prior,pass),pass),next,"scope-a",[blue]);
 assert.equal(plan.windowStart,"2026-12-02");
 assert.equal(plan.fetchStart,next.start);
 assert.deepEqual(plan.history.map(e=>e.title),["finished","exact boundary"]);
 const later=bounds(new Date("2026-12-11T00:01:00+09:00"));
 const previous={...prior,windowEnd:"2027-01-10",events:[...plan.history,prior.events[1]]};
 assert.equal(prepareHistory(previous,later,"scope-a",[blue]).history.length,3);
});
test("upgrades a legacy snapshot using only the current allowlist, without a wider date range",()=>{
 const {scopeTag,...legacy}=prior;
 const plan=prepareHistory(legacy,next,"scope-a",[blue]);
 assert.equal(plan.windowStart,"2026-12-02");
 assert.equal(plan.fetchStart,first.start);
 assert.deepEqual(plan.history,[]);
});
test("unverifiable ciphertext, scope changes, and missing coverage stop history updates",()=>{
 const e=seal(prior,pass);
 assert.throws(()=>openPrevious(e,"wrong-test-key-456"));
 assert.throws(()=>prepareHistory(prior,next,"scope-b",[blue]),/selection changed/);
 assert.throws(()=>prepareHistory({...prior,windowEnd:"2026-12-02"},next,"scope-a",[blue]),/discontinuous/);
});
