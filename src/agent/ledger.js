// SPDX-License-Identifier: Apache-2.0
import {DatabaseSync} from 'node:sqlite';
import {existsSync,lstatSync,openSync,closeSync,readFileSync,constants} from 'node:fs';
import {join} from 'node:path';
import {privateDirectory,digest,requireThat,Denied} from './appliance.js';
const now=()=>new Date().toISOString();
function worker(pid) {
  try {
    const stat=readFileSync('/proc/'+pid+'/stat','utf8');
    const start=stat.slice(stat.lastIndexOf(')')+2).split(' ')[19];
    return digest(readFileSync('/proc/sys/kernel/random/boot_id','utf8')+':'+pid+':'+start);
  } catch { return null; }
}
export function ledger(state,project='local') {
  requireThat(typeof project==='string' && /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$/.test(project),'INVALID_PROJECT');
  const path=join(privateDirectory(state),'agent-receipts.sqlite');
  try {
    const fd=openSync(path,constants.O_RDONLY|constants.O_CREAT|constants.O_NOFOLLOW,0o600);closeSync(fd);
    for(const suffix of ['','-journal','-wal','-shm']) {
      if(!existsSync(path+suffix))continue;
      const st=lstatSync(path+suffix);
      requireThat(st.isFile()&&st.nlink===1&&st.uid===process.getuid()&&!(st.mode&0o077),'UNSAFE_LEDGER');
    }
  } catch { throw new Denied('UNSAFE_LEDGER'); }
  const db=new DatabaseSync(path,{allowExtension:false});
  try {
    db.exec(`PRAGMA trusted_schema=OFF; PRAGMA busy_timeout=2500; PRAGMA synchronous=FULL;
      CREATE TABLE IF NOT EXISTS agent_owner(slot INTEGER PRIMARY KEY CHECK(slot=1), project TEXT NOT NULL, user_id INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL,
        phase TEXT NOT NULL, body TEXT NOT NULL, pid INTEGER, owner TEXT);
      CREATE UNIQUE INDEX IF NOT EXISTS active ON runs(phase) WHERE phase='running';
      CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY, event TEXT NOT NULL, previous TEXT NOT NULL, hash TEXT NOT NULL);`);
  } catch {db.close();throw new Denied('AUDIT_UNAVAILABLE');}
  // An unbound ledger with earlier v1 receipts can only be opened as local.
  // A project switch requires a fresh owner-only directory, never relabel existing evidence.
  try {
    transaction(()=>{
      const present=db.prepare('SELECT 1 FROM runs LIMIT 1').get();
      db.prepare('INSERT OR IGNORE INTO agent_owner VALUES (1,?,?)').run(present?'local':project,process.getuid());
      const owner=db.prepare('SELECT project,user_id FROM agent_owner WHERE slot=1').get();
      requireThat(owner.project===project && owner.user_id===process.getuid(),'LEDGER_SCOPE_MISMATCH');
    });
  } catch(e){db.close();throw e instanceof Denied?e:new Denied('AUDIT_UNAVAILABLE');}
  const one=id=>db.prepare('SELECT * FROM runs WHERE id=?').get(id);
  function transaction(fn) {
    db.exec('BEGIN IMMEDIATE');
    try { const result=fn(); db.exec('COMMIT');return result; }
    catch(e){db.exec('ROLLBACK');throw e;}
  }
  function record(body) {
    const prior=db.prepare('SELECT hash FROM audit ORDER BY seq DESC LIMIT 1').get()?.hash||'0'.repeat(64);
    const event=JSON.stringify({schema:'sandbox.agent.audit/v1',time:now(),requestId:body.requestId,
      actor:body.actor,project,profile:body.profile,phase:body.phase,reason:body.failure,receiptSHA256:digest(JSON.stringify(body))});
    db.prepare('INSERT INTO audit(event,previous,hash) VALUES(?,?,?)').run(event,prior,digest(prior+event));
  }
  function complete(body) {
    const r=db.prepare("UPDATE runs SET phase=?,body=?,pid=NULL,owner=NULL WHERE id=? AND phase='running' AND fingerprint=?")
      .run(body.phase,JSON.stringify(body),body.requestId,body.requestDigest);
    requireThat(r.changes===1,'STALE_RESULT');record(body);return body;
  }
  return {
    reserve(body){
      return transaction(()=>{
        const row=one(body.requestId);
        if (row) {
          requireThat(row.fingerprint===body.requestDigest,'REQUEST_CHANGED');
          return {duplicate:true,receipt:JSON.parse(row.body)};
        }
        requireThat(!db.prepare("SELECT id FROM runs WHERE phase='running'").get(),'AGENT_BUSY');
        const tag=worker(process.pid);
        requireThat(tag,'OWNERSHIP_UNAVAILABLE');
        db.prepare('INSERT INTO runs VALUES(?,?,?,?,?,?)').run(body.requestId,body.requestDigest,'running',JSON.stringify(body),process.pid,tag);
        record(body);
        return {duplicate:false};
      });
    },
    finish(body){return transaction(()=>complete(body));},
    inspect(id){const row=one(id);requireThat(row,'RECEIPT_NOT_FOUND');return JSON.parse(row.body);},
    list(before=Number.MAX_SAFE_INTEGER,limit=50){
      requireThat(Number.isSafeInteger(before)&&before>0&&Number.isInteger(limit)&&limit>0&&limit<=100,'INVALID_PAGE');
      return db.prepare('SELECT rowid AS cursor,body FROM runs WHERE rowid<? ORDER BY rowid DESC LIMIT ?').all(before,limit)
        .map(x=>({cursor:x.cursor,receipt:JSON.parse(x.body)}));
    },
    reconcile(){
      return transaction(()=>{
        const row=db.prepare("SELECT * FROM runs WHERE phase='running'").get();
        if(!row)return {reconciled:0};
        const current=worker(row.pid);
        requireThat(current!==row.owner && (current||!existsSync('/proc/'+row.pid)),'AGENT_BUSY');
        const old=JSON.parse(row.body);
        // No automatic retry and no claim that a lost hypervisor was successfully reaped.
        requireThat(Date.now()-Date.parse(old.requestedAt)>240000,'CLEANUP_PENDING');
        complete({...old,phase:'interrupted',failure:'SUPERVISOR_LOST',finishedAt:now(),cleanup:'unknown'});
        return {reconciled:1};
      });
    },
    audit(after=0,limit=100){
      requireThat(Number.isSafeInteger(after)&&after>=0&&Number.isInteger(limit)&&limit>0&&limit<=200,'INVALID_PAGE');
      const rows=db.prepare('SELECT * FROM audit WHERE seq>? ORDER BY seq LIMIT ?').all(after,limit);
      let prev=after===0?'0'.repeat(64):db.prepare('SELECT hash FROM audit WHERE seq=?').get(after)?.hash;
      return rows.map(row=>{
        requireThat(row.previous===prev&&digest(prev+row.event)===row.hash,'AUDIT_CHAIN_BROKEN');
        prev=row.hash;
        const event=JSON.parse(row.event);
        if(event.phase!=='running')requireThat(event.receiptSHA256===digest(one(event.requestId)?.body??''),'RECEIPT_CHANGED');
        return {...row,event};
      });
    },
    report(after=0){
      // A claim and its disposition are contiguous because the ledger admits one VM.
      // Export only terminal pairs. An in-flight job stays on the next page.
      requireThat(Number.isSafeInteger(after)&&after>=0&&after%2===0,'INVALID_PAGE');
      return transaction(()=>{
        const head=db.prepare('SELECT seq,hash FROM audit ORDER BY seq DESC LIMIT 1').get();
        const count=db.prepare('SELECT count(*) AS n FROM runs').get().n;
        const live=!!db.prepare("SELECT id FROM runs WHERE phase='running'").get();
        requireThat((head?.seq||0)===count*2-Number(live),'AUDIT_CHAIN_BROKEN');
        const anchor=after===0?'0'.repeat(64):db.prepare('SELECT hash FROM audit WHERE seq=?').get(after)?.hash;
        requireThat(anchor&&after<=count*2,'INVALID_PAGE');
        const events=this.audit(after,100);
        const pairs=[];
        let previous=anchor,cursor=after;
        for(let i=0;i<events.length;i+=2){
          const started=events[i],end=events[i+1];
          requireThat(started.seq===cursor+1&&started.previous===previous&&started.event.phase==='running','AUDIT_CHAIN_BROKEN');
          const current=one(started.event.requestId);
          requireThat(current,'RECEIPT_CHANGED');
          if(!end){
            requireThat(live&&current.phase==='running'&&started.seq===head.seq,'AUDIT_CHAIN_BROKEN');
            break;
          }
          const r=JSON.parse(current.body);
          // Preserve original bytes of pre-project local records. Never infer a tenant.
          const inScope=p=>p===project||(p===undefined&&project==='local');
          requireThat(inScope(r.project)&&inScope(started.event.project)&&inScope(end.event.project)&&
            started.event.project===r.project&&r.actor===`linux:uid:${process.getuid()}`&&
            end.seq===cursor+2&&end.previous===started.hash&&end.event.phase===r.phase&&
            r.phase!=='running'&&started.event.requestId===r.requestId&&
            end.event.requestId===r.requestId&&r.requestDigest===current.fingerprint,'RECEIPT_CHANGED');
          pairs.push({started,end,receipt:r});
          previous=end.hash;cursor=end.seq;
        }
        requireThat(pairs.length===Math.min(50,count-Number(live)-after/2),'AUDIT_CHAIN_BROKEN');
        return {schema:'sandbox.agent.report/v1',scope:'terminal-only',project,generatedAt:now(),
          after,anchor,through:cursor,head:previous,pending:live,more:cursor<2*(count-Number(live)),pairs};
      });
    },
    close(){db.close();}
  };
}
