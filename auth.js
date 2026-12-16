const c=require('crypto');
exports.hashPw=pw=>{const s=c.randomBytes(16).toString('hex');return s+':'+c.scryptSync(String(pw),s,64).toString('hex')};
exports.checkPw=(pw,st)=>{const [s,h]=String(st).split(':');if(!h)return false;
  const x=c.scryptSync(String(pw),s,64),y=Buffer.from(h,'hex');return x.length===y.length&&c.timingSafeEqual(x,y)};
