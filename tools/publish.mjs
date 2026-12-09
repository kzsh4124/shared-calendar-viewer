import { createSign, createDecipheriv, createHmac, pbkdf2Sync } from "node:crypto";
import { mkdir,copyFile,writeFile } from "node:fs/promises";
import { seal, rounds } from "./crypto.mjs";
const palette=["#315e91","#8b3a67","#247354","#9a4e10","#65528b","#277180","#9e3d39","#536326","#7b5144","#4e6174"];
const scope="https://www.googleapis.com/auth/calendar.events.readonly";
const tokenUrl="https://oauth2.googleapis.com/token";
const api="https://www.googleapis.com/calendar/v3/calendars/";
const previousUrl="https://kzsh4124.github.io/shared-calendar-viewer/calendar.enc.json";
const maxEnvelope=16*1024*1024;
const enc=x=>Buffer.from(JSON.stringify(x)).toString("base64url");
const date=x=>new Intl.DateTimeFormat("sv-SE",{timeZone:"Asia/Tokyo"}).format(x);
export function bounds(now=new Date()) {
  const origin=new Date(date(now)+"T00:00:00+09:00").getTime();
  const day=86400000;
  return {start:new Date(origin-7*day).toISOString(),end:new Date(origin+31*day).toISOString()};
}
async function call(url, opts={}) {
  const res=await fetch(url,{...opts,signal:AbortSignal.timeout(20000),redirect:"error"});
  if (!res.ok) throw Error("Google endpoint returned HTTP "+res.status);
  return res.json();
}
export function openPrevious(envelope,pass) {
  if(envelope?.v!==1) throw Error("Unsupported previous snapshot");
  const salt=Buffer.from(envelope.salt,"base64"),iv=Buffer.from(envelope.iv,"base64");
  const combined=Buffer.from(envelope.ciphertext,"base64");
  if(salt.length!==16||iv.length!==12||combined.length<16||combined.length>maxEnvelope)
    throw Error("Invalid previous snapshot");
  const key=pbkdf2Sync(pass,salt,rounds,32,"sha256");
  const aes=createDecipheriv("aes-256-gcm",key,iv);
  aes.setAAD(Buffer.from("calendar-pages:v1"));
  aes.setAuthTag(combined.subarray(-16));
  return JSON.parse(Buffer.concat([aes.update(combined.subarray(0,-16)),aes.final()]).toString("utf8"));
}
const dayTime=value=>{
  if(typeof value!=="string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) throw Error("Invalid snapshot date");
  const t=Date.parse(value+"T00:00:00+09:00");
  if(!Number.isFinite(t)||date(new Date(t))!==value) throw Error("Invalid snapshot date");
  return t;
};
const eventTime=(s,allDay)=>allDay?dayTime(s):Date.parse(s);
function validEvent(e,colors) {
  return typeof e?.title==="string" && typeof e.allDay==="boolean" && colors.includes(e.color) &&
    Number.isFinite(eventTime(e.start,e.allDay)) && Number.isFinite(eventTime(e.end,e.allDay)) &&
    eventTime(e.start,e.allDay)<=eventTime(e.end,e.allDay);
}
export function prepareHistory(previous,r,scopeTag,colors) {
  const low=dayTime(previous.windowStart), high=dayTime(previous.windowEnd);
  const cutoff=Date.parse(r.start), upper=Date.parse(r.end);
  if(!Number.isFinite(Date.parse(previous.published)) || low>=high || high<cutoff || high>upper ||
     !Array.isArray(previous.events) || previous.events.some(e=>!validEvent(e,colors)))
    throw Error("Invalid or discontinuous previous snapshot");
  const windowStart=low<cutoff?previous.windowStart:date(new Date(r.start));
  if(previous.scopeTag===undefined) {
    // Upgrade once: legacy colors do not identify calendars. Re-read its existing
    // date range from the current allowlist instead of carrying unbound rows.
    return {windowStart,fetchStart:new Date(Math.min(low,cutoff)).toISOString(),history:[]};
  }
  if(previous.scopeTag!==scopeTag) throw Error("Calendar selection changed; refusing to carry old history");
  // Calendar API timeMin is an exclusive filter on end time. An event
  // ending exactly at the boundary won't be in the fresh response.
  const history=previous.events.filter(e=>eventTime(e.end,e.allDay)<=cutoff)
    .map(({title,start,end,allDay,color})=>({title,start,end,allDay,color}));
  return {windowStart,fetchStart:r.start,history};
}
async function readPrevious(pass) {
  try {
    const res=await fetch(previousUrl+"?history="+Date.now(),{cache:"no-store",redirect:"error",signal:AbortSignal.timeout(20000)});
    if(!res.ok||!res.body) throw Error("Previous snapshot unavailable");
    const chunks=[];let size=0;
    for await(const chunk of res.body){
      size+=chunk.length;
      if(size>maxEnvelope) throw Error("Previous snapshot too large");
      chunks.push(chunk);
    }
    return openPrevious(JSON.parse(Buffer.concat(chunks).toString("utf8")),pass);
  } catch {
    throw Error("Previous encrypted snapshot could not be verified; existing deployment preserved.");
  }
}
async function tokenFor(service) {
  if(service.type!=="service_account" || !/^[^@]+@[^@]+\.iam\.gserviceaccount\.com$/.test(service.client_email)||!service.private_key) throw Error("Invalid service account credentials");
  const now=Math.floor(Date.now()/1000);
  const msg=enc({alg:"RS256",typ:"JWT"})+"."+enc({iss:service.client_email,scope,aud:tokenUrl,iat:now,exp:now+600});
  const sig=createSign("RSA-SHA256").update(msg).sign(service.private_key).toString("base64url");
  const response=await call(tokenUrl,{method:"POST",body:new URLSearchParams({grant_type:"urn:ietf:params:oauth:grant-type:jwt-bearer",assertion:msg+"."+sig})});
  if(!response.access_token) throw Error("No access token returned");
  return response.access_token;
}
export function minimized(item,color) {
  if(item.status==="cancelled" || !item.start || !item.end) return null;
  const allDay=Boolean(item.start.date), start=allDay?item.start.date:item.start.dateTime, end=allDay?item.end.date:item.end.dateTime;
  if(!start || !end) return null;
  const title=String(item.summary||"予定あり").slice(0,250);
  return {title,start,end,allDay,color};
}
async function calendar(id,color,token,r) {
  const events=[];
  const url=new URL(api+encodeURIComponent(id)+"/events");
  url.search=new URLSearchParams({singleEvents:"true",showDeleted:"false",timeMin:r.start,timeMax:r.end,timeZone:"Asia/Tokyo",maxResults:"2500",fields:"nextPageToken,items(summary,start(date,dateTime),end(date,dateTime),status)"});
  for(let n=0;n<20;n++){
    const data=await call(url,{headers:{Authorization:"Bearer "+token}});
    for(const e of data.items||[]) {const v=minimized(e,color);if(v)events.push(v);}
    if(!data.nextPageToken) return events;
    url.searchParams.set("pageToken",data.nextPageToken);
  }
  throw Error("Calendar page limit reached; snapshot not published");
}
async function main() {
  const matching=JSON.parse(process.env.CALENDAR_IDS||"[]");
  if(!Array.isArray(matching)||!matching.length||matching.length>palette.length||matching.some(id=>typeof id!=="string"||!id.trim())||new Set(matching).size!==matching.length) throw Error("Configure 1 to 10 distinct calendar IDs");
  const pass=process.env.VIEWER_PASSPHRASE;
  seal({},pass);
  const service=JSON.parse(process.env.GOOGLE_SERVICE_ACCOUNT||"{}");
  const r=bounds();
  const scopeTag=createHmac("sha256",pass).update(JSON.stringify(["calendar-history:v1",service.client_email,matching])).digest("hex");
  const previous=await readPrevious(pass);
  const plan=prepareHistory(previous,r,scopeTag,palette);
  const token=await tokenFor(service);
  const events=[...plan.history];
  for(let i=0;i<matching.length;i++) events.push(...await calendar(matching[i],palette[i],token,{start:plan.fetchStart,end:r.end}));
  const cipher=seal({published:new Date().toISOString(),windowStart:plan.windowStart,windowEnd:date(new Date(r.end)),scopeTag,events},pass);
  const envelope=JSON.stringify(cipher);
  if(Buffer.byteLength(envelope)>maxEnvelope) throw Error("Encrypted snapshot exceeds allowed size; existing deployment preserved.");
  await mkdir("site",{recursive:true});
  await copyFile("web/index.html","site/index.html");
  await writeFile("site/calendar.enc.json",envelope);
  await writeFile("site/.nojekyll","");
}
if(process.argv[1] && new URL("file://"+process.argv[1]).href===import.meta.url) main().catch(err=>{
  // Only include locally defined, fixed diagnostic categories; never print account info, responses, or credentials.
  const code=/HTTP (\d{3})$/.exec(err.message)?.[1];
  const safe=[
    "Previous encrypted snapshot could not be verified; existing deployment preserved.",
    "Invalid or discontinuous previous snapshot",
    "Calendar selection changed; refusing to carry old history",
    "Encrypted snapshot exceeds allowed size; existing deployment preserved."
  ];
  console.error(code?"Google Calendar or OAuth returned HTTP "+code:
    safe.includes(err.message)?err.message:"Calendar snapshot not built; check secrets and allowlist.");
  process.exitCode=1;
});
