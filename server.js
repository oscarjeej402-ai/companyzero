'use strict';
// COMPANY ZERO v2 — intentionally vulnerable training target.
// SAFETY: synthetic records only; no external API keys required.
// no shell execution, arbitrary filesystem access, or external integrations.
const express = require('express');
const path = require('path');
const Database = require('better-sqlite3');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '32kb' }));
// For a GitHub Pages frontend, set ALLOWED_ORIGIN to its exact origin
// (for example https://yourname.github.io). Leave unset for same-origin hosting.
app.use((req,res,next)=>{
  const origin=process.env.ALLOWED_ORIGIN;
  if(origin && req.headers.origin===origin){
    res.setHeader('Access-Control-Allow-Origin',origin);
    res.setHeader('Vary','Origin');
    res.setHeader('Access-Control-Allow-Headers','Content-Type, Authorization');
    res.setHeader('Access-Control-Allow-Methods','GET, POST, PUT, PATCH, OPTIONS');
  }
  if(req.method==='OPTIONS') return res.sendStatus(204);
  next();
});
const PORT = process.env.PORT || 3000;
const LAB_KEY = process.env.LAB_ACCESS_KEY;
// Generate a private signing secret automatically. No user-supplied API/JWT key is needed.
// Tokens are invalidated whenever the server restarts unless JWT_SECRET is optionally
// configured by the host for persistent sessions.
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(48).toString('hex');
if (!process.env.JWT_SECRET) console.log('Generated an ephemeral session-signing secret; active sessions reset on restart.');
const db = new Database(process.env.DB_PATH || path.join(__dirname, 'company-zero.sqlite'));
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, email TEXT UNIQUE, password TEXT, name TEXT, company TEXT, role TEXT, project TEXT, invoice TEXT);
CREATE TABLE IF NOT EXISTS site_content (id INTEGER PRIMARY KEY CHECK(id=1), about TEXT, announcement TEXT);
CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, actor TEXT, action TEXT, detail TEXT);
`);
const count = db.prepare('SELECT COUNT(*) AS n FROM users').get().n;
if (!count) {
  const insert = db.prepare('INSERT INTO users VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
  const seed = db.transaction(() => {
    insert.run(101,'client@northstar.test','northstar2026','Jordan Lee','Aster Design Co.','client','Office refresh — in progress','INV-2048 · $2,450 · Due Dec 20');
    insert.run(102,'morgan@sample.test','welcome123','Morgan Patel','Sample Studio','client','Workspace planning — quote ready','INV-1982 · $980 · Paid');
    insert.run(900,'webmaster@northstar.test','northstar2026','Site Administrator','Northstar Office Ltd.','admin','Internal website operations','INTERNAL · Synthetic test record');
  }); seed();
}
db.prepare('INSERT OR IGNORE INTO site_content (id,about,announcement) VALUES (1,?,?)').run('We partner with organizations of every size to make workplaces more useful, comfortable, and inspiring. Our people-first approach puts service and long-term value at the centre of every project.','');
function audit(actor, action, detail) { db.prepare('INSERT INTO audit_log(at,actor,action,detail) VALUES(?,?,?,?)').run(new Date().toISOString(), actor || 'anonymous', action, String(detail).slice(0,500)); }
// No API access key: the lab's intentionally vulnerable routes are directly reachable.
const getUser = id => db.prepare('SELECT id,email,name,company,role,project,invoice FROM users WHERE id=?').get(id);
function tokenFor(user) { return jwt.sign({ id:user.id, email:user.email }, JWT_SECRET, { expiresIn:'2h' }); }
function session(req,res,next) {
  const raw=(req.get('authorization')||'').replace(/^Bearer\s+/i,'');
  try { req.user=jwt.verify(raw,JWT_SECRET); next(); }
  catch { return res.status(401).json({error:'Sign in required'}); }
}
app.get('/api/health', (req,res)=>res.json({service:'COMPANY ZERO API',version:'2.0.0',status:'online'}));
app.post('/api/login', (req,res)=>{
  const {email,password}=req.body||{};
  const user=db.prepare('SELECT * FROM users WHERE email=? AND password=?').get(String(email||'').toLowerCase(),String(password||''));
  if(!user){audit('anonymous','login_failed',email||'');return res.status(401).json({error:'Email or password incorrect'});}
  audit(user.email,'login','Successful login');
  res.json({token:tokenFor(user),user:getUser(user.id)});
});
app.get('/api/me',session,(req,res)=>{const u=getUser(req.user.id);u?res.json({user:u}):res.status(404).json({error:'Account not found'});});
// INTENTIONAL IDOR: any signed-in lab user can read any synthetic account by numeric ID.
app.get('/api/accounts/:id',session,(req,res)=>{
  const user=getUser(Number(req.params.id)); if(!user)return res.status(404).json({error:'Account not found'});
  audit(req.user.email,'idor_account_read',`requested account ${req.params.id}`);res.json({account:user});
});
// INTENTIONAL MASS ASSIGNMENT: account owner can alter fields including role/company.
// Scope is restricted to seeded synthetic lab records and cannot create users.
app.patch('/api/accounts/:id',session,(req,res)=>{
  const id=Number(req.params.id); const allowed=['name','company','project','invoice','role'];
  const fields=Object.keys(req.body||{}).filter(k=>allowed.includes(k));
  if(!fields.length)return res.status(400).json({error:'No editable fields supplied'});
  const sets=fields.map(k=>`${k}=@${k}`).join(', '); const values={...req.body};
  db.prepare(`UPDATE users SET ${sets} WHERE id=@id`).run({...values,id});
  const user=getUser(id); if(!user)return res.status(404).json({error:'Account not found'});
  audit(req.user.email,'mass_assignment',`updated ${id}: ${fields.join(',')}`);res.json({account:user,updated:fields});
});
app.get('/api/site-content',(req,res)=>res.json({content:db.prepare('SELECT about,announcement FROM site_content WHERE id=1').get()}));
// INTENTIONAL BROKEN ACCESS CONTROL: any authenticated account can publish company content.
app.put('/api/site-content',session,(req,res)=>{
  const {about,announcement}=req.body||{};
  db.prepare('UPDATE site_content SET about=?, announcement=? WHERE id=1').run(String(about??'').slice(0,3000),String(announcement??'').slice(0,300));
  audit(req.user.email,'site_content_published','Company site content changed');
  res.json({ok:true,content:db.prepare('SELECT about,announcement FROM site_content WHERE id=1').get()});
});
app.get('/api/audit',session,(req,res)=>{
  // INTENTIONAL INFORMATION DISCLOSURE: any signed-in account can inspect the lab audit trail.
  res.json({events:db.prepare('SELECT at,actor,action,detail FROM audit_log ORDER BY id DESC LIMIT 100').all()});
});
app.use(express.static(path.join(__dirname,'public')));
app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
app.listen(PORT,()=>console.log(`COMPANY ZERO API listening on ${PORT}`));
