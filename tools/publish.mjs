import { createSign } from "node:crypto";
import { mkdir,copyFile,writeFile } from "node:fs/promises";
import { seal } from "./crypto.mjs";
const palette=["#315e91","#8b3a67","#247354","#9a4e10","#65528b","#277180","#9e3d39","#536326","#7b5144","#4e6174"];
const scope="https://www.googleapis.com/auth/calendar.events.readonly";
const tokenUrl="https://oauth2.googleapis.com/token";
const api="https://www.googleapis.com/calendar/v3/calendars/";
const enc=x=>Buffer.from(JSON.stringify(x)).toString("base64url");
const date=x=>new Intl.DateTimeFormat("sv-SE",{timeZone:"Asia/Tokyo"}).format(x);
function bounds() {
  const origin=new Date(date(new Date())+"T00:00:00+09:00").getTime();
  const day=86400000;
  return {start:new Date(origin-7*day).toISOString(),end:new Date(origin+31*day).toISOString()};
}
async function call(url, opts={}) {
  const res=await fetch(url,{...opts,signal:AbortSignal.timeout(20000),redirect:"error"});
  if (!res.ok) throw Error("Google endpoint returned HTTP "+res.status);
  return res.json();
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
  const masked=["private","confidential"].includes(item.visibility);
  const title=masked?"予定あり":String(item.summary||"予定あり").slice(0,250);
  return {title,start,end,allDay,color};
}
async function calendar(id,color,token,r) {
  const events=[];
  const url=new URL(api+encodeURIComponent(id)+"/events");
  url.search=new URLSearchParams({singleEvents:"true",showDeleted:"false",timeMin:r.start,timeMax:r.end,timeZone:"Asia/Tokyo",maxResults:"2500",fields:"nextPageToken,items(summary,start(date,dateTime),end(date,dateTime),visibility,status)"});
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
  const token=await tokenFor(JSON.parse(process.env.GOOGLE_SERVICE_ACCOUNT||"{}"));
  const r=bounds(),events=[];
  for(let i=0;i<matching.length;i++) events.push(...await calendar(matching[i],palette[i],token,r));
  const cipher=seal({published:new Date().toISOString(),windowStart:date(new Date(r.start)),windowEnd:date(new Date(r.end)),events},pass);
  await mkdir("site",{recursive:true});
  await copyFile("web/index.html","site/index.html");
  await writeFile("site/calendar.enc.json",JSON.stringify(cipher));
  await writeFile("site/.nojekyll","");
}
if(process.argv[1] && new URL("file://"+process.argv[1]).href===import.meta.url) main().catch(err=>{
  // Only include locally defined, fixed diagnostic categories; never print account info, responses, or credentials.
  const code=/HTTP (\d{3})$/.exec(err.message)?.[1];
  console.error(code?"Google Calendar or OAuth returned HTTP "+code:"Calendar snapshot not built; check secrets and allowlist.");
  process.exitCode=1;
});
