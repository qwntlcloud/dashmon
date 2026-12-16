const Database=require('better-sqlite3'),express=require('express'),fs=require('fs'),net=require('net'),snmp=require('net-snmp'),dgram=require('dgram');
const crypto=require('crypto'),{execFile}=require('child_process'),{hashPw,checkPw}=require('./auth');
const {RouterOSAPI}=require('node-routeros');
const {createDecoder}=require('./netflow');
const {summarizeSourceAsns}=require('./flow-analytics');
const IF_SEC=+process.env.IF_SEC||2,RET=(+process.env.RETENTION_DAYS||14)*86400,PORT=process.env.PORT||8888,EVERY=(+process.env.POLL_SEC||15)*1000,KEEP=240,F='data/devices.json';
const FLOW_PORT=Number(process.env.NETFLOW_PORT||2055),FLOW_HOST=process.env.NETFLOW_HOST||'0.0.0.0';
const ASN_DB_PATH=process.env.ASN_DB_PATH||'data/GeoLite2-ASN.mmdb';
fs.mkdirSync('data',{recursive:true});
let devices=fs.existsSync(F)?JSON.parse(fs.readFileSync(F)):[];
const state={},busy={},routerSessions=new Map(),log=[];
let asnDb=null,asnDbError=null,asnDbReady=Promise.resolve();
if(fs.existsSync(ASN_DB_PATH)){
  asnDbReady=require('maxmind').open(ASN_DB_PATH).then(db=>{
    asnDb=db;console.log('ASN database loaded');
  }).catch(e=>{
    asnDbError=String(e.message||e);console.error('Unable to load ASN database:',asnDbError);
  });
}else if(process.env.ASN_DB_PATH){
  asnDbError=`Configured ASN database not found: ${ASN_DB_PATH}`;
  console.error(asnDbError);
}
const SF='data/settings.json';
let settings={order:[],slide:[],pingSlide:[],interval:15,...(fs.existsSync(SF)?JSON.parse(fs.readFileSync(SF)):{})};
if(typeof settings.slideAll!=='boolean')settings.slideAll=!settings.slide.length;
const PF='data/ping-targets.json';
let pingTargets=fs.existsSync(PF)?JSON.parse(fs.readFileSync(PF)):[];
const pingState={},pingBusy=new Set();
const saveS=()=>fs.writeFileSync(SF,JSON.stringify(settings,null,1));
const saveP=()=>fs.writeFileSync(PF,JSON.stringify(pingTargets,null,1));
const sorted=()=>{const o=settings.order,k=d=>{const i=o.indexOf(d.id);return i<0?1e9:i};return[...devices].sort((a,b)=>k(a)-k(b))};

// ===== SQLite: riwayat grafik =====
const db=new Database('data/monitor.db');db.pragma('journal_mode=WAL');db.pragma('synchronous=NORMAL');
db.exec(`CREATE TABLE IF NOT EXISTS samples(device_id TEXT,t INTEGER,lat REAL,cpu REAL,ram REAL,temp REAL);
CREATE INDEX IF NOT EXISTS ix_s ON samples(device_id,t);
CREATE TABLE IF NOT EXISTS if_samples(device_id TEXT,t INTEGER,name TEXT,rx REAL,tx REAL);
CREATE INDEX IF NOT EXISTS ix_i ON if_samples(device_id,name,t);
CREATE TABLE IF NOT EXISTS events(t INTEGER,device_id TEXT,name TEXT,status TEXT,latency REAL,note TEXT);
CREATE INDEX IF NOT EXISTS ix_e ON events(device_id,t);
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY,v TEXT);
CREATE TABLE IF NOT EXISTS alerts(t INTEGER,device_id TEXT,kind TEXT,text TEXT,ok INTEGER,err TEXT);
CREATE TABLE IF NOT EXISTS flow_records(t INTEGER,exporter TEXT,src TEXT,dst TEXT,src_port INTEGER,dst_port INTEGER,protocol INTEGER,bytes REAL,packets REAL,src_as INTEGER,dst_as INTEGER,input_if INTEGER,output_if INTEGER);
CREATE INDEX IF NOT EXISTS ix_flow_t ON flow_records(t);
CREATE INDEX IF NOT EXISTS ix_flow_src_t ON flow_records(src,t);`);
const insS=db.prepare('INSERT INTO samples VALUES(?,?,?,?,?,?)'),insI=db.prepare('INSERT INTO if_samples VALUES(?,?,?,?,?)'),insE=db.prepare('INSERT INTO events VALUES(?,?,?,?,?,?)');
const saveIf=db.transaction((id,t,rows)=>rows.forEach(r=>insI.run(id,t,r.name,r.rx,r.tx)));
const qS=db.prepare('SELECT CAST((t-?)*1.0/? AS INTEGER) i,AVG(lat) lat,AVG(cpu) cpu,AVG(ram) ram,AVG(temp) temp,COUNT(*) n,SUM(lat IS NULL) m FROM samples WHERE device_id=? AND t>=? GROUP BY i');
const qI=db.prepare('SELECT CAST((t-?)*1.0/? AS INTEGER) i,AVG(rx) rx,AVG(tx) tx FROM if_samples WHERE device_id=? AND name=? AND t>=? GROUP BY i');
const qE=db.prepare('SELECT t,device_id id,name,status,latency,note FROM events WHERE device_id=? ORDER BY t DESC LIMIT 10');
const purge=()=>{const c=Math.floor(Date.now()/1000)-RET;for(const t of['samples','if_samples','events','alerts','flow_records'])db.prepare(`DELETE FROM ${t} WHERE t<?`).run(c)};
const purgeDev=id=>{for(const t of['samples','if_samples','events','alerts'])db.prepare(`DELETE FROM ${t} WHERE device_id=?`).run(id);for(let i=log.length;i--;)if(log[i].id===id)log.splice(i,1)};
db.prepare('SELECT t,device_id id,name,status,latency,note FROM events ORDER BY t DESC LIMIT 60').all().forEach(e=>log.push({...e,t:e.t*1000}));
purge();setInterval(purge,3600e3);

// ===== Authentication, roles, and device assignments =====
db.exec(`CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT UNIQUE COLLATE NOCASE,pass TEXT,role TEXT,all_devices INTEGER DEFAULT 0,devices TEXT DEFAULT '[]');
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user_id INTEGER,exp INTEGER);`);
const SESS=7*86400,sha=t=>crypto.createHash('sha256').update(t).digest('hex'),DUMMY=hashPw('x'),fails=new Map(),now_=()=>Math.floor(Date.now()/1000);
const noUsers=()=>!db.prepare('SELECT 1 FROM users').get();
if(noUsers())console.log('[SETUP] No admin account exists. Open http://localhost:'+PORT+' to create the first admin account.');
setInterval(()=>{db.prepare('DELETE FROM sessions WHERE exp<?').run(now_());fails.clear()},3600e3);
function getUser(q){const m=/(?:^|;\s*)hm_sid=([a-f0-9]{64})/.exec(q.headers.cookie||'');if(!m)return null;
  const u=db.prepare('SELECT u.*,s.token tok FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.exp>?').get(sha(m[1]),now_());return u||null}
function startSession(q,r,uid){const tok=crypto.randomBytes(32).toString('hex');
  db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(sha(tok),uid,now_()+SESS);
  r.set('Set-Cookie',`hm_sid=${tok}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESS}${q.secure||q.headers['x-forwarded-proto']==='https'?'; Secure':''}`)}
function gate(q,r,n){const u=q.user=getUser(q),p=q.path;
  if(noUsers()){if(p==='/setup.html'||p==='/api/setup')return n();
    return p.startsWith('/api/')?r.status(503).json({error:'No admin account exists. Open the setup page.'}):r.redirect('/setup.html')}
  if(p==='/setup.html')return r.redirect(u?'/':'/login.html');
  if(u||p==='/login.html'||p==='/api/login')return n();
  if(p.startsWith('/api/'))return r.status(401).json({error:'Not signed in'});
  r.redirect('/login.html')}
function adm(q,r,n){q.user&&q.user.role==='admin'?n():r.status(403).json({error:'Only admins can perform this action'})}
const allowed=u=>u.role==='admin'||u.all_devices?null:new Set(JSON.parse(u.devices||'[]'));
const canSee=(u,id)=>{const a=allowed(u);return !a||a.has(id)};
const pub=u=>({id:u.id,username:u.username,role:u.role,all:!!u.all_devices,devices:JSON.parse(u.devices||'[]')});
const killSess=(uid,except)=>db.prepare('DELETE FROM sessions WHERE user_id=? AND token<>?').run(uid,except||'');
const unalloc=id=>{for(const u of db.prepare('SELECT id,devices FROM users').all())db.prepare('UPDATE users SET devices=? WHERE id=?').run(JSON.stringify(JSON.parse(u.devices||'[]').filter(x=>x!==id)),u.id)};
const save=()=>fs.writeFileSync(F,JSON.stringify(devices,null,1));
const app=express();app.use(express.json());
app.use(gate);app.use(express.static('public'));

const flowDecoder=createDecoder(),flowStats={packets:0,records:0,errors:0,lastPacket:null,exporters:new Set(),error:null};
const saveFlow=db.prepare('INSERT INTO flow_records VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)');
const saveFlows=db.transaction((records,t,exporter)=>records.forEach(x=>saveFlow.run(t,exporter,x.src,x.dst,x.srcPort,x.dstPort,x.protocol,x.bytes,x.packets,x.srcAs,x.dstAs,x.inputIf,x.outputIf)));
const flowSocket=dgram.createSocket('udp4');
flowSocket.on('message',(packet,remote)=>{
  const exporter=remote.address.replace(/^::ffff:/,'');
  flowStats.packets++;flowStats.lastPacket=Date.now();if(flowStats.exporters.size<256)flowStats.exporters.add(exporter);
  try{
    const records=flowDecoder(packet,exporter);
    if(records.length)saveFlows(records,Math.floor(Date.now()/1000),exporter);
    flowStats.records+=records.length;
  }catch(e){flowStats.errors++;flowStats.lastError=String(e.message||e);console.error('NetFlow v9 packet rejected:',flowStats.lastError)}
});
flowSocket.on('error',e=>{flowStats.error=String(e.message||e);console.error(`NetFlow UDP listener ${FLOW_HOST}:${FLOW_PORT}:`,flowStats.error);flowSocket.close()});
flowSocket.bind(FLOW_PORT,FLOW_HOST,()=>{flowStats.error=null;console.log(`NetFlow v9: listening on ${FLOW_HOST}:${FLOW_PORT}/UDP`)});

const tcp=(host,port)=>new Promise((ok,no)=>{const t=Date.now(),s=net.connect({host,port,timeout:3000},()=>{s.destroy();ok(Date.now()-t)});
  s.on('error',no).on('timeout',()=>{s.destroy();no(new Error('timeout'))})});
const fmtUp=sec=>{sec=Math.floor(sec);return `${Math.floor(sec/86400)}d ${Math.floor(sec%86400/3600)}h ${Math.floor(sec%3600/60)}m`};
const str=v=>Buffer.isBuffer(v)?v.toString():String(v);
const num=v=>Buffer.isBuffer(v)?Number(BigInt('0x'+(v.toString('hex')||'0'))):Number(v);
const hiddenInterface=i=>i.dynamic===true||i.dynamic==='true'||/(?:pppoe|vpn|wireguard|pptp|l2tp|sstp|ovpn)/i.test(`${i.name} ${i.type||''}`);
async function getRouterSession(d){
  let c=routerSessions.get(d.id);
  if(c)return c;
  const port=+d.port||8728;
  c=new RouterOSAPI({host:d.host,user:d.user,password:d.pass,port,timeout:8});
  try{await c.connect()}catch(e){try{c.close()}catch(x){}throw e}
  routerSessions.set(d.id,c);return c;
}
function dropRouterSession(id){
  const c=routerSessions.get(id);
  if(c){routerSessions.delete(id);try{c.close()}catch(e){}}
}

// hitung bps dari selisih counter byte (sampel pertama/counter reset dilewati)
function setIf(s,list,now){
  s.ifaces=[];s.fresh=[];
  for(const i of list.filter(i=>!hiddenInterface(i))){
    if(!i.up){delete s.prev[i.name];s.ifaces.push({name:i.name,up:false,rx:0,tx:0});continue}
    const p=s.prev[i.name];s.prev[i.name]={rx:i.rx,tx:i.tx,t:now};
    let r=null;
    if(p&&i.rx>=p.rx&&i.tx>=p.tx){const dt=(now-p.t)/1000;r={rx:(i.rx-p.rx)*8/dt,tx:(i.tx-p.tx)*8/dt}}
    s.ifaces.push({name:i.name,up:i.up,rx:r?r.rx:0,tx:r?r.tx:0});
    if(r)s.fresh.push({name:i.name,rx:r.rx,tx:r.tx});
  }
}

async function pollMT(d,s){
  const port=+d.port||8728;
  try{s.latency=await tcp(d.host,port)}catch(e){dropRouterSession(d.id);throw e}
  const c=await getRouterSession(d);
  try{
    const r=(await c.write('/system/resource/print'))[0];
    const h=await c.write('/system/health/print').catch(()=>[]);
    s.model=r['board-name'];s.version=r.version;s.uptime=String(r.uptime).replace(/([dhm])/g,'$1 ').trim();
    s.cpu=+r['cpu-load'];s.ram=Math.round(100-(+r['free-memory']/+r['total-memory'])*100);
    s.temp=null;
    for(const x of h){const v=x['cpu-temperature']||x.temperature||((x.name==='cpu-temperature'||x.name==='temperature')&&x.value);if(v)s.temp=+v}
    try{
      const entries=await c.write('/log/print',['=.proplist=.id,time,topics,message']);
      s.routerLogs=entries.slice(-50).reverse().map(x=>({time:x.time||'',topics:x.topics||'',message:x.message||''}));
      s.routerLogError=null;
    }catch(e){s.routerLogError=String(e.message||e)}
  }catch(e){dropRouterSession(d.id);throw e}
}

async function pollOLT(d,s){
  const se=snmp.createSession(d.host,d.community||'public',{version:d.version==='1'?snmp.Version1:snmp.Version2c,port:+d.port||161,timeout:3000,retries:1});
  try{
    const keys=['cpuOid','ramOid','tempOid'].filter(k=>d[k]);
    const t=Date.now();
    const v=await new Promise((ok,no)=>se.get(['1.3.6.1.2.1.1.1.0','1.3.6.1.2.1.1.5.0','1.3.6.1.2.1.1.3.0',...keys.map(k=>d[k])],(e,x)=>e?no(e):ok(x)));
    s.latency=Date.now()-t;
    if(snmp.isVarbindError(v[0]))throw new Error('SNMP: unable to read sysDescr');
    s.model=str(v[0].value).split('\n')[0].slice(0,80);s.uptime=fmtUp(num(v[2].value)/100);
    s.cpu=s.ram=s.temp=null;
    keys.forEach((k,i)=>{const x=v[3+i];s[k.replace('Oid','')]=snmp.isVarbindError(x)?null:num(x.value)});
  }finally{se.close()}
}

function snmpWalk(se,oid){return new Promise((ok,no)=>{const o={};
  se.subtree(oid,25,vb=>vb.forEach(x=>{if(!snmp.isVarbindError(x))o[x.oid.split('.').pop()]=x.value}),e=>e?no(e):ok(o))})}
async function pollTraffic(d){
  const s=state[d.id];
  if(!s||s.status!=='online'||busy[d.id])return;
  busy[d.id]=1;
  try{
    if(d.type==='mikrotik'){
      const c=await getRouterSession(d);
      try{
        const ifs=await c.write('/interface/print',['=stats=']);
        setIf(s,ifs.filter(i=>i.disabled!=='true').map(i=>({name:i.name,type:i.type,dynamic:i.dynamic,up:i.running==='true',rx:+i['rx-byte'],tx:+i['tx-byte']})),Date.now());
      }catch(e){dropRouterSession(d.id);throw e}
    }else{
      const se=snmp.createSession(d.host,d.community||'public',{version:d.version==='1'?snmp.Version1:snmp.Version2c,port:+d.port||161,timeout:3000,retries:1});
      try{
        const [ds,st,rx,tx]=await Promise.all(['1.3.6.1.2.1.2.2.1.2','1.3.6.1.2.1.2.2.1.8','1.3.6.1.2.1.31.1.1.1.6','1.3.6.1.2.1.31.1.1.1.10'].map(oid=>snmpWalk(se,oid)));
        setIf(s,Object.keys(ds).map(i=>({name:str(ds[i]),up:+st[i]===1,rx:num(rx[i]||0),tx:num(tx[i]||0)})),Date.now());
      }finally{se.close()}
    }
    const now=Date.now(),ts=Math.floor(now/1000);
    if(s.fresh.length&&now-(s.lastIf||0)>=IF_SEC*1000){s.lastIf=now;saveIf(d.id,ts,s.fresh)}
  }catch(e){console.error(`Traffic poll failed for ${d.name}:`,e.message)}
  finally{busy[d.id]=0}
}

const addLog=(d,s)=>{const e={t:Date.now(),id:d.id,name:d.name,status:s.status,latency:s.latency,note:s.status==='online'?'Connection normal':s.error};
  log.unshift(e);log.length=Math.min(log.length,60);try{insE.run(Math.floor(e.t/1000),e.id,e.name,e.status,e.latency??null,e.note)}catch(x){}};
async function poll(d){
  if(busy[d.id])return;busy[d.id]=1;
  const s=state[d.id]||(state[d.id]={history:[],prev:{}});const was=s.status;
  try{await(d.type==='mikrotik'?pollMT:pollOLT)(d,s);s.status='online';s.error=null}
  catch(e){s.status='offline';s.error=String(e.message||e);s.latency=null;s.ifaces=[];s.fresh=[];s.prev={}}
  if(s.status!==was)addLog(d,s);
  try{alerts.check(d,s)}catch(e){console.error('alert:',e.message)}
  const on=s.status==='online',v=x=>on&&x!=null?x:null,ts=Math.floor(Date.now()/1000);
  s.history.push({lat:v(s.latency),cpu:v(s.cpu),ram:v(s.ram),temp:v(s.temp)});if(s.history.length>KEEP)s.history.shift();
  try{insS.run(d.id,ts,v(s.latency),v(s.cpu),v(s.ram),v(s.temp))}
  catch(e){console.error('DB:',e.message)}
  busy[d.id]=0;
}
const brief=d=>{const s=state[d.id]||{},h=s.history||[],top=[...(s.ifaces||[])].filter(i=>i.up).sort((a,b)=>b.rx+b.tx-a.rx-a.tx)[0];
  return{id:d.id,type:d.type,name:d.name,host:d.host,status:s.status||'pending',latency:s.latency,cpu:s.cpu,ram:s.ram,uptime:s.uptime,error:s.error,
    temp:s.temp,traffic:top?{name:top.name,rx:top.rx,tx:top.tx}:null,
    loss:h.length?Math.round(h.filter(x=>x.lat==null).length/h.length*100):0,spark:h.slice(-60).map(x=>x.lat)}};

function ping(host){
  const windows=process.platform==='win32',started=Date.now();
  const args=windows?['-n','1','-w','3000',host]:['-c','1','-W','3',host];
  return new Promise((resolve,reject)=>execFile('ping',args,{timeout:4000,windowsHide:true,maxBuffer:8192},(err,stdout,stderr)=>{
    if(err)return reject(new Error(String(stderr||err.message||'Ping failed').trim()));
    const output=String(stdout),match=output.match(/time[=<]\s*([\d.]+)\s*ms/i);
    resolve(match?+match[1]:Date.now()-started);
  }));
}
async function pollPing(target){
  if(pingBusy.has(target.id))return;
  pingBusy.add(target.id);
  const s=pingState[target.id]||(pingState[target.id]={status:'pending',latency:null,error:null,history:[]});
  try{s.latency=await ping(target.host);s.status='online';s.error=null}
  catch(e){s.latency=null;s.status='offline';s.error=String(e.message||e)}
  s.checkedAt=Date.now();
  s.history.push({t:s.checkedAt,latency:s.latency,status:s.status});if(s.history.length>60)s.history.shift();
  pingBusy.delete(target.id);
}
const briefPing=t=>({id:t.id,name:t.name,host:t.host,...(pingState[t.id]||{status:'pending',latency:null,error:null,history:[]})});
const validHost=host=>host.length<=253&&(net.isIP(host)>0||host.split('.').every(x=>x.length>0&&x.length<=63&&/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(x)));
app.get('/api/pings',(q,r)=>r.json({targets:pingTargets.map(briefPing)}));
app.post('/api/pings',adm,async(q,r)=>{
  const b=q.body||{},name=String(b.name||'').trim(),host=String(b.host||'').trim();
  if(!name||name.length>48||!host||!validHost(host))return r.status(400).json({error:'A name (up to 48 characters) and a valid IP address or hostname are required'});
  if(pingTargets.some(t=>t.host.toLowerCase()===host.toLowerCase()))return r.status(409).json({error:'This address is already being monitored'});
  const t={id:crypto.randomBytes(8).toString('hex'),name,host};
  pingTargets.push(t);saveP();await pollPing(t);r.status(201).json(briefPing(t));
});
app.delete('/api/pings/:id',adm,(q,r)=>{
  if(!pingTargets.some(t=>t.id===q.params.id))return r.sendStatus(404);
  pingTargets=pingTargets.filter(t=>t.id!==q.params.id);delete pingState[q.params.id];saveP();
  const pingSlide=(settings.pingSlide||[]).filter(id=>id!==q.params.id);
  if(pingSlide.length!==(settings.pingSlide||[]).length){settings.pingSlide=pingSlide;saveS()}
  r.sendStatus(204);
});
app.get('/api/devices',(q,r)=>r.json({devices:sorted().filter(d=>canSee(q.user,d.id)).map(brief),log:log.filter(x=>canSee(q.user,x.id))}));
app.get('/api/flows',async(q,r)=>{
  await asnDbReady;
  const range=Math.min(7*86400,Math.max(600,+q.query.range||3600)),now=Math.floor(Date.now()/1000),start=now-range;
  const filters=[],params=[start];
  const src=String(q.query.src||'').trim().slice(0,64),dst=String(q.query.dst||'').trim().slice(0,64);
  if(src){filters.push('src=?');params.push(src)}
  if(dst){filters.push('dst=?');params.push(dst)}
  if(q.query.protocol!==undefined&&q.query.protocol!==''){
    const protocol=Number(q.query.protocol);
    if(!Number.isInteger(protocol)||protocol<0||protocol>255)return r.status(400).json({error:'Protocol must be a number from 0 to 255'});
    filters.push('protocol=?');params.push(protocol);
  }
  const where='t>=?'+(filters.length?' AND '+filters.join(' AND '):'');
  const total=db.prepare(`SELECT COALESCE(SUM(bytes),0) bytes,COALESCE(SUM(packets),0) packets,COUNT(*) flows,COUNT(DISTINCT exporter) exporters FROM flow_records WHERE ${where}`).get(...params);
  const bucketSize=Math.max(10,Math.ceil(range/120)),from=Math.floor(start/bucketSize)*bucketSize,bucketCount=Math.min(800,Math.ceil((now-from)/bucketSize)+1);
  const sourceExpr='src';
  const topSources=db.prepare(`SELECT ${sourceExpr} source,SUM(bytes) bytes,SUM(packets) packets,COUNT(*) flows FROM flow_records WHERE ${where} GROUP BY source ORDER BY bytes DESC LIMIT 20`).all(...params);
  const asnSourceRows=db.prepare(`SELECT src,src_as,SUM(bytes) bytes,COUNT(*) flows FROM flow_records WHERE ${where} GROUP BY src,src_as ORDER BY bytes DESC`).all(...params);
  const topAsns=summarizeSourceAsns(asnSourceRows,asnDb).slice(0,8);
  const topKeys=topSources.slice(0,5).map(x=>x.source);
  const chartRows=topKeys.length?db.prepare(`SELECT CAST((t-?)/? AS INTEGER) bucket,CASE WHEN ${sourceExpr} IN (${topKeys.map(()=>'?').join(',')}) THEN ${sourceExpr} ELSE 'Other' END source,SUM(bytes) bytes FROM flow_records WHERE ${where} GROUP BY bucket,source`).all(from,bucketSize,...topKeys,...params):[];
  const sourceRows=topSources.length?db.prepare(`SELECT CAST((t-?)/? AS INTEGER) bucket,${sourceExpr} source,SUM(bytes) bytes FROM flow_records WHERE ${where} AND ${sourceExpr} IN (${topSources.map(()=>'?').join(',')}) GROUP BY bucket,source`).all(from,bucketSize,...params,...topSources.map(x=>x.source)):[];
  const seriesMap=new Map(topKeys.map(key=>[key,{key,values:Array(bucketCount).fill(0)}]));
  const other=Array(bucketCount).fill(0);
  for(const row of chartRows){
    if(row.bucket<0||row.bucket>=bucketCount)continue;
    const values=seriesMap.get(row.source)?.values||other;
    values[row.bucket]+=Number(row.bytes||0)*8/bucketSize;
  }
  if(chartRows.some(x=>!seriesMap.has(x.source)))seriesMap.set('Other',{key:'Other',values:other});
  const grouped=new Map();
  for(const row of sourceRows){
    const entry=grouped.get(row.source)||{key:row.source,bytes:0,rates:Array(bucketCount).fill(0)};
    if(row.bucket>=0&&row.bucket<bucketCount){entry.bytes+=Number(row.bytes||0);entry.rates[row.bucket]+=Number(row.bytes||0)*8/bucketSize}
    grouped.set(row.source,entry);
  }
  const shareTotal=Number(total.bytes)||0;
  const sources=[...grouped.values()].map(x=>{
    const rates=x.rates,sorted=[...rates].sort((a,b)=>a-b);
    return{key:x.key,bytes:x.bytes,share:shareTotal?x.bytes/shareTotal*100:0,min:Math.min(...rates),max:Math.max(...rates),last:rates.filter(Boolean).slice(-1)[0]||0,average:rates.reduce((a,b)=>a+b,0)/rates.length,p95:sorted[Math.max(0,Math.ceil(sorted.length*.95)-1)]||0};
  }).sort((a,b)=>b.bytes-a.bytes).slice(0,20);
  const breakdown=(expr,alias,limit=8)=>db.prepare(`SELECT ${expr} ${alias},SUM(bytes) bytes,COUNT(*) flows FROM flow_records WHERE ${where} GROUP BY ${alias} ORDER BY bytes DESC LIMIT ${limit}`).all(...params);
  const ports=breakdown("COALESCE(CAST(src_port AS TEXT),'Unknown')",'label');
  const protocols=breakdown("COALESCE(CAST(protocol AS TEXT),'Unknown')",'label');
  const destinations=breakdown('dst','label');
  r.json({
    range,from:from*1000,to:now*1000,listener:{host:FLOW_HOST,port:FLOW_PORT,packets:flowStats.packets,records:flowStats.records,errors:flowStats.errors,lastError:flowStats.lastError,lastPacket:flowStats.lastPacket,exporters:flowStats.exporters.size,error:flowStats.error},
    totals:{bytes:Number(total.bytes)||0,packets:Number(total.packets)||0,flows:Number(total.flows)||0,exporters:Number(total.exporters)||0,rateBps:(Number(total.bytes)||0)*8/range},
    chart:{step:bucketSize*1000,from:from*1000,series:[...seriesMap.values()]},
    sources,topSources,topAsns,asnDatabase:{enabled:!!asnDb,error:!!asnDbError},ports,protocols,destinations
  });
});
app.get('/api/devices/:id',(q,r)=>{
  const d=devices.find(x=>x.id===q.params.id);if(!d||!canSee(q.user,d.id))return r.sendStatus(404);
  const s=state[d.id]||{},range=Math.min(30*86400,Math.max(600,+q.query.range||3600));
  const bucket=Math.max(Math.ceil(range/120),IF_SEC),now=Math.floor(Date.now()/1000),from=Math.floor((now-range)/bucket)*bucket,n=Math.floor((now-from)/bucket)+1;
  const history=Array.from({length:n},()=>({lat:null,cpu:null,ram:null,temp:null}));let tot=0,miss=0;
  for(const x of qS.all(from,bucket,d.id,from))if(history[x.i]){history[x.i]={lat:x.lat,cpu:x.cpu,ram:x.ram,temp:x.temp};tot+=x.n;miss+=x.m}
  const ifh={};
  for(const i of s.ifaces||[]){
    ifh[i.name]=Array.from({length:n},()=>({rx:0,tx:0}));
    for(const x of qI.all(from,bucket,d.id,i.name,from))if(ifh[i.name][x.i])ifh[i.name][x.i]={rx:x.rx,tx:x.tx}
  }
  r.json({...brief(d),loss:tot?Math.round(miss/tot*100):0,model:s.model,version:s.version,temp:s.temp,ifaces:s.ifaces||[],ifh,history,from:from*1000,to:now*1000,
    routerLogs:s.routerLogs||[],routerLogError:s.routerLogError||null,
    log:qE.all(d.id).map(e=>({...e,t:e.t*1000}))})});
app.post('/api/devices',adm,async(q,r)=>{
  const b=q.body;
  if(!b.name||!b.host||!['mikrotik','olt'].includes(b.type))return r.status(400).json({error:'Type, name, and IP address are required'});
  const d={...b,id:Date.now().toString(36)};devices.push(d);save();await poll(d);r.json(brief(d))});
app.delete('/api/devices/:id',adm,(q,r)=>{devices=devices.filter(x=>x.id!==q.params.id);delete state[q.params.id];dropRouterSession(q.params.id);save();purgeDev(q.params.id);unalloc(q.params.id);
  settings.order=settings.order.filter(x=>x!==q.params.id);settings.slide=settings.slide.filter(x=>x!==q.params.id);saveS();r.sendStatus(204)});
app.get('/api/settings',(q,r)=>{const a=allowed(q.user),pingSlide=(settings.pingSlide||[]).filter(id=>pingTargets.some(t=>t.id===id));
  r.json(a?{...settings,order:settings.order.filter(x=>a.has(x)),slide:settings.slide.filter(x=>a.has(x)),pingSlide}: {...settings,pingSlide})});
app.put('/api/settings',adm,(q,r)=>{const b=q.body||{},ids=Array.isArray(b.order)?b.order.map(String):[];
  const pingSlide=Array.isArray(b.pingSlide)?b.pingSlide.map(String):(settings.pingSlide||[]);
  settings={order:ids,slide:(Array.isArray(b.slide)?b.slide.map(String):[]).filter(x=>ids.includes(x)),
    slideAll:typeof b.slideAll==='boolean'?b.slideAll:(Array.isArray(b.slide)?!b.slide.length:settings.slideAll),
    pingSlide:[...new Set(pingSlide)].filter(id=>pingTargets.some(t=>t.id===id)),flowSlide:b.flowSlide===true,
    interval:Math.min(300,Math.max(5,+b.interval||15))};
  saveS();r.json(settings)});;

app.post('/api/login',(q,r)=>{
  const b=q.body||{},name=String(b.username||''),key=q.ip+'|'+name.toLowerCase(),f=fails.get(key);
  if(f&&f.until>Date.now())return r.status(429).json({error:'Too many attempts. Please try again in a few minutes.'});
  const u=db.prepare('SELECT * FROM users WHERE username=?').get(name);
  if(!(checkPw(b.password||'',u?u.pass:DUMMY)&&u)){const n=(f&&f.n||0)+1;fails.set(key,{n,until:n>=5?Date.now()+300000:0});return r.status(401).json({error:'Incorrect username or password'})}
  fails.delete(key);startSession(q,r,u.id);r.json({ok:1})});
app.post('/api/setup',(q,r)=>{
  if(!noUsers())return r.status(403).json({error:'An admin account has already been created'});
  const b=q.body||{},name=String(b.username||'').trim();
  if(!/^[A-Za-z0-9_.-]{3,32}$/.test(name))return r.status(400).json({error:'Username must be 3–32 characters (letters, numbers, _, ., or -)'});
  if(String(b.password||'').length<6)return r.status(400).json({error:'Password must be at least 6 characters'});
  const id=db.prepare("INSERT INTO users(username,pass,role) VALUES(?,?,'admin')").run(name,hashPw(b.password)).lastInsertRowid;
  startSession(q,r,id);r.json({ok:1})});
const alerts=require('./alert')({db,app,adm,getDevices:()=>devices,state});
app.post('/api/logout',(q,r)=>{if(q.user)db.prepare('DELETE FROM sessions WHERE token=?').run(q.user.tok);r.set('Set-Cookie','hm_sid=; HttpOnly; Path=/; Max-Age=0').sendStatus(204)});
app.get('/api/me',(q,r)=>r.json({username:q.user.username,role:q.user.role}));
app.post('/api/password',(q,r)=>{const b=q.body||{};
  if(!checkPw(b.old||'',q.user.pass))return r.status(400).json({error:'Current password is incorrect'});
  if(String(b.new||'').length<6)return r.status(400).json({error:'New password must be at least 6 characters'});
  db.prepare('UPDATE users SET pass=? WHERE id=?').run(hashPw(b.new),q.user.id);killSess(q.user.id,q.user.tok);r.json({ok:1})});
const devIds=b=>(Array.isArray(b.devices)?b.devices.map(String):[]).filter(id=>devices.some(d=>d.id===id));
app.get('/api/users',adm,(q,r)=>r.json(db.prepare('SELECT * FROM users ORDER BY username').all().map(pub)));
app.post('/api/users',adm,(q,r)=>{const b=q.body||{},name=String(b.username||'').trim();
  if(!/^[A-Za-z0-9_.-]{3,32}$/.test(name))return r.status(400).json({error:'Username must be 3–32 characters (letters, numbers, _, ., or -)'});
  if(String(b.password||'').length<6)return r.status(400).json({error:'Password must be at least 6 characters'});
  if(db.prepare('SELECT 1 FROM users WHERE username=?').get(name))return r.status(409).json({error:'This username is already taken'});
  const id=db.prepare('INSERT INTO users(username,pass,role,all_devices,devices) VALUES(?,?,?,?,?)').run(name,hashPw(b.password),b.role==='admin'?'admin':'user',b.all?1:0,JSON.stringify(devIds(b))).lastInsertRowid;
  r.json(pub(db.prepare('SELECT * FROM users WHERE id=?').get(id)))});
app.put('/api/users/:id',adm,(q,r)=>{const u=db.prepare('SELECT * FROM users WHERE id=?').get(q.params.id);if(!u)return r.sendStatus(404);
  const b=q.body||{},role=b.role?(b.role==='admin'?'admin':'user'):u.role;
  if(u.role==='admin'&&role!=='admin'&&db.prepare("SELECT COUNT(*) c FROM users WHERE role='admin'").get().c<2)return r.status(400).json({error:'At least one admin account must remain'});
  if(b.password&&String(b.password).length<6)return r.status(400).json({error:'Password must be at least 6 characters'});
  db.prepare('UPDATE users SET role=?,all_devices=?,devices=?,pass=? WHERE id=?').run(role,b.all===undefined?u.all_devices:(b.all?1:0),b.devices===undefined?u.devices:JSON.stringify(devIds(b)),b.password?hashPw(b.password):u.pass,u.id);
  if(b.password)killSess(u.id,u.id===q.user.id?q.user.tok:'');
  r.json(pub(db.prepare('SELECT * FROM users WHERE id=?').get(u.id)))});
app.delete('/api/users/:id',adm,(q,r)=>{const u=db.prepare('SELECT * FROM users WHERE id=?').get(q.params.id);if(!u)return r.sendStatus(404);
  if(u.id===q.user.id)return r.status(400).json({error:'You cannot delete your own account'});
  db.prepare('DELETE FROM sessions WHERE user_id=?').run(u.id);db.prepare('DELETE FROM users WHERE id=?').run(u.id);r.sendStatus(204)});
for(const d of devices)state[d.id]={history:db.prepare('SELECT lat,cpu,ram,temp FROM samples WHERE device_id=? ORDER BY t DESC LIMIT ?').all(d.id,KEEP).reverse(),prev:{}};
devices.forEach(poll);setInterval(()=>devices.forEach(poll),EVERY);
setInterval(()=>devices.forEach(pollTraffic),IF_SEC*1000);
pingTargets.forEach(pollPing);setInterval(()=>pingTargets.forEach(pollPing),EVERY);
for(const sg of['SIGINT','SIGTERM'])process.on(sg,()=>{for(const id of routerSessions.keys())dropRouterSession(id);try{flowSocket.close()}catch(e){}try{db.close()}catch(e){}process.exit(0)});
app.listen(PORT,()=>console.log('Dashmon: http://localhost:'+PORT));
