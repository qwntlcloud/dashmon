// Telegram alerts for device/interface status changes and scheduled summaries.
const API=process.env.TELEGRAM_API||'https://api.telegram.org';
module.exports=function({db,app,adm,getDevices,state}){
  const DEF={enabled:false,token:'',chat:'',retries:2,devDown:true,ifDown:true,ignore:'',muted:[],dailyTime:'',everyHours:0};
  const load=k=>{const r=db.prepare('SELECT v FROM kv WHERE k=?').get(k);return r?JSON.parse(r.v):null};
  const put=(k,v)=>db.prepare('INSERT INTO kv VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').run(k,JSON.stringify(v));
  let C={...DEF,...load('alert')};
  const esc=s=>String(s??'').replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
  const tm=()=>new Date().toLocaleString('en-GB',{day:'2-digit',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit',hour12:false});
  const dur=ms=>{const m=Math.max(1,Math.round(ms/60000)),plural=(n,s)=>n+' '+s+(n===1?'':'s');return m<60?plural(m,'minute'):m<1440?plural(Math.floor(m/60),'hour')+' '+plural(m%60,'minute'):plural(Math.floor(m/1440),'day')+' '+plural(Math.floor(m%1440/60),'hour')};
  const sleep=ms=>new Promise(r=>setTimeout(r,ms));
  const hint=e=>/chat not found/i.test(e)?e+' — send /start to the bot first, or add it to the group':/not found|unauthorized/i.test(e)?'Invalid bot token ('+e+')':e;
  const ready=c=>c.enabled&&c.token&&c.chat;

  async function send(token,chat,text){
    let last;
    for(let i=0;i<3;i++){
      let r,d;
      try{
        r=await fetch(`${API}/bot${token}/sendMessage`,{method:'POST',headers:{'Content-Type':'application/json'},
          body:JSON.stringify({chat_id:chat,text:text.slice(0,4000),parse_mode:'HTML',disable_web_page_preview:true}),signal:AbortSignal.timeout(10000)});
        d=await r.json().catch(()=>({}));
      }catch(e){last=new Error('Unable to connect to Telegram ('+((e.cause&&e.cause.code)||e.name)+')');await sleep(2000);continue}
      if(d.ok)return;
      last=new Error(d.description||'HTTP '+r.status);
      if(r.status<500&&r.status!==429)throw last;
      await sleep(2000);
    }
    throw last;
  }
  async function notify(kind,devId,text,o={}){
    const c=o.cfg||C;let ok=1,err='';
    try{await send(c.token,c.chat,text)}catch(e){ok=0;err=e.message}
    try{db.prepare('INSERT INTO alerts VALUES(?,?,?,?,?,?)').run(Math.floor(Date.now()/1000),devId||'',kind,text.replace(/<[^>]+>/g,''),ok,err)}catch(e){}
    if(!ok)console.error('Failed to send alert:',err);
    return {ok,err};
  }

  // ---- Detect status changes after each device poll ----
  function check(d,s){
    if(!ready(C)||C.muted.includes(d.id))return;
    if(s.status==='offline'){
      s.fail=(s.fail||0)+1;s.downSince=s.downSince||Date.now();
      if(C.devDown&&s.fail>=C.retries&&!s.alertedDown){s.alertedDown=true;
        notify('down',d.id,`🔴 <b>DOWN</b> ${esc(d.name)} (${esc(d.host)})\n${esc(s.error||'not responding')}\n🕒 ${tm()}`)}
      return;
    }
    if(s.alertedDown)notify('up',d.id,`🟢 <b>UP</b> ${esc(d.name)} (${esc(d.host)})\nWas down for ${dur(Date.now()-s.downSince)}\n🕒 ${tm()}`);
    s.fail=0;s.downSince=null;s.alertedDown=false;
    if(C.ifDown&&s.ifaces)ifCheck(d,s);
  }
  function ifCheck(d,s){
    const st=s.ifs||(s.ifs={}),down=[],up=[];
    const pats=C.ignore.split(',').map(x=>x.trim()).filter(Boolean).map(g=>new RegExp('^'+g.replace(/[.+^${}()|[\]\\]/g,'\\$&').replace(/\*/g,'.*')+'$','i'));
    for(const i of s.ifaces){
      if(pats.some(r=>r.test(i.name)))continue;
      const x=st[i.name]||(st[i.name]={seenUp:false,cnt:0,alerted:false});
      if(i.up){if(x.alerted)up.push(i.name);x.seenUp=true;x.cnt=0;x.alerted=false}
      else if(x.seenUp){x.cnt++;if(x.cnt>=C.retries&&!x.alerted){x.alerted=true;down.push(i.name)}}
    }
    const fmt=a=>a.slice(0,15).map(esc).join(', ')+(a.length>15?` (+${a.length-15} more)`:'');
    if(down.length)notify('if_down',d.id,`⚠️ <b>Interface DOWN</b> — ${esc(d.name)}\n${fmt(down)}\n🕒 ${tm()}`);
    if(up.length)notify('if_up',d.id,`✅ <b>Interface UP</b> — ${esc(d.name)}\n${fmt(up)}\n🕒 ${tm()}`);
  }

  // ---- Status summary ----
  function summary(){
    const devs=getDevices(),lines=[],idown=[];let on=0;
    for(const d of devs){
      const s=state[d.id]||{},ok=s.status==='online';if(ok)on++;
      let x=ok?`${s.latency} ms`:esc(s.error||'no data yet');
      if(ok&&s.cpu!=null)x+=` · CPU ${Math.round(s.cpu)}%`;
      if(ok&&s.ram!=null)x+=` · RAM ${Math.round(s.ram)}%`;
      if(ok&&s.temp!=null)x+=` · ${s.temp}°C`;
      lines.push(`${ok?'🟢':s.status==='offline'?'🔴':'⚪'} <b>${esc(d.name)}</b> — ${x}`);
      for(const [n,v] of Object.entries(s.ifs||{}))if(v.alerted)idown.push(`${esc(d.name)}: ${esc(n)}`);
    }
    return `📊 <b>Dashmon Summary</b>\n🕒 ${tm()}\nTotal ${devs.length} · 🟢 ${on} online · 🔴 ${devs.length-on} offline\n\n`+lines.join('\n')
      +(idown.length?`\n\n⚠️ <b>Interface down</b>\n`+idown.slice(0,20).join('\n')+(idown.length>20?`\n(+${idown.length-20} more)`:''):'');
  }
  setInterval(()=>{
    if(!ready(C))return;
    const n=new Date(),day=n.toLocaleDateString('sv-SE'),mins=n.getHours()*60+n.getMinutes(),st=load('alert_state')||{};
    let due=false,dirty=false;
    if(C.dailyTime){const [h,m]=C.dailyTime.split(':').map(Number),diff=mins-(h*60+m);if(diff>=0&&diff<10&&st.day!==day){st.day=day;due=dirty=true}}
    if(C.everyHours>0){if(!st.last){st.last=Date.now();dirty=true}else if(Date.now()-st.last>=C.everyHours*36e5)due=true}
    if(due){st.last=Date.now();dirty=true}
    if(dirty)put('alert_state',st);
    if(due)notify('summary','',summary());
  },30000).unref();

  // ---- Admin API ----
  const mask=c=>({...c,token:'',hasToken:!!c.token,tokenHint:c.token?c.token.slice(0,5)+'…'+c.token.slice(-4):''});
  const creds=b=>({tok:String(b.token||'').trim()||C.token,chat:String(b.chat||'').trim()||C.chat});
  app.get('/api/alert',adm,(q,r)=>r.json({...mask(C),history:db.prepare('SELECT t,kind,text,ok,err FROM alerts ORDER BY t DESC LIMIT 20').all().map(x=>({...x,t:x.t*1000}))}));
  app.put('/api/alert',adm,(q,r)=>{
    const b=q.body||{},n={...C};
    if(b.token!==undefined&&String(b.token).trim()){const t=String(b.token).trim();
      if(!/^\d{5,}:[A-Za-z0-9_-]{20,}$/.test(t))return r.status(400).json({error:'Invalid bot token format (example: 123456789:AAH...)'});n.token=t}
    if(b.chat!==undefined){const ch=String(b.chat).trim();
      if(ch&&!/^(-?\d{4,}|@[A-Za-z0-9_]{4,})$/.test(ch))return r.status(400).json({error:'Chat ID must be a number (optionally prefixed with -) or @groupname'});n.chat=ch}
    n.enabled=!!b.enabled;n.devDown=!!b.devDown;n.ifDown=!!b.ifDown;
    n.retries=Math.min(10,Math.max(1,parseInt(b.retries)||2));n.ignore=String(b.ignore||'').slice(0,500);
    n.muted=(Array.isArray(b.muted)?b.muted.map(String):[]).filter(id=>getDevices().some(d=>d.id===id));
    if(b.dailyTime&&!/^([01]\d|2[0-3]):[0-5]\d$/.test(b.dailyTime))return r.status(400).json({error:'Invalid daily summary time format'});
    n.dailyTime=b.dailyTime||'';n.everyHours=Math.min(168,Math.max(0,parseInt(b.everyHours)||0));
    if(n.enabled&&(!n.token||!n.chat))return r.status(400).json({error:'Enter the bot token and chat ID before enabling alerts'});
    C=n;put('alert',n);r.json(mask(n));
  });
  app.post('/api/alert/test',adm,async(q,r)=>{
    const {tok,chat}=creds(q.body||{});if(!tok||!chat)return r.status(400).json({error:'Enter the bot token and chat ID first'});
    const x=await notify('test','',`✅ <b>Test notification</b>\nDashmon is connected to Telegram.\n🕒 ${tm()}`,{cfg:{token:tok,chat}});
    x.ok?r.json({ok:1}):r.status(400).json({error:hint(x.err)});
  });
  app.post('/api/alert/summary',adm,async(q,r)=>{
    const {tok,chat}=creds(q.body||{});if(!tok||!chat)return r.status(400).json({error:'Enter the bot token and chat ID first'});
    const x=await notify('summary','',summary(),{cfg:{token:tok,chat}});
    x.ok?r.json({ok:1}):r.status(400).json({error:hint(x.err)});
  });
  return {check,summary};
};
