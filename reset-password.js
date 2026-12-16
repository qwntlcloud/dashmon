// Reset a password: node reset-password.js USERNAME NEW_PASSWORD (run from the app directory)
const D=require('better-sqlite3'),{hashPw}=require('./auth');
const [,,u,pw]=process.argv;
if(!u||!pw||pw.length<6){console.log('Usage: node reset-password.js USERNAME NEW_PASSWORD (at least 6 characters)');process.exit(1)}
const db=new D('data/monitor.db');
const x=db.prepare('SELECT id FROM users WHERE username=?').get(u);
if(!x){console.log('User not found');process.exit(1)}
db.prepare('UPDATE users SET pass=? WHERE id=?').run(hashPw(pw),x.id);db.prepare('DELETE FROM sessions WHERE user_id=?').run(x.id);
console.log('Password changed for',u);
