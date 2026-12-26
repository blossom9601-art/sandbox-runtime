/* Shared, DOM-free operations contracts. Values are observations, never estimates. */
(function(g){
  'use strict';
  const running=new Set(['running','installing']);
  const terminal=new Set(['stopped','exited','succeeded','failed','created']);
  function filter(rows,{query='',type='',phase=''}={}){
    const q=query.trim().toLocaleLowerCase();
    return rows.filter(r=>(!type||r.type===type)&&(!phase||r.state===phase)&&(!q||[r.name,r.id,r.type,r.state,r.endpoint].some(v=>String(v??'').toLocaleLowerCase().includes(q))));
  }
  function sort(rows,key='name',direction=1){return [...rows].sort((a,b)=>{
    const x=a[key],y=b[key];if(x==null&&y==null)return a.id.localeCompare(b.id);if(x==null)return 1;if(y==null)return -1;
    return direction*(typeof x==='number'&&typeof y==='number'?x-y:String(x).localeCompare(String(y),undefined,{numeric:true}))||a.id.localeCompare(b.id);
  });}
  function eligibility(row,action,connected=true){
    if(!connected)return 'disconnected';
    if(!row)return 'missing';
    if(!row.actions?.includes(action))return 'unsupported';
    if(action==='start'&&!['stopped','created','exited'].includes(row.state))return 'stateBlocked';
    if(action==='stop'&&!running.has(row.state))return 'stateBlocked';
    if(action==='remove'&&!['stopped','exited','failed','created'].includes(row.state))return 'stateBlocked';
    return null;
  }
  function observed(task,row){
    if(task.action==='remove')return !row||row.state==='deleted';
    if(!row)return false;
    return task.action==='start'?running.has(row.state):task.action==='stop'?['stopped','exited'].includes(row.state):false;
  }
  function csv(rows,columns){
    const cell=v=>'"'+String(v??'').replace(/^[=+\-@\t\r]/,"'$&").replaceAll('"','""')+'"';
    return [columns.map(c=>cell(c.label)).join(','),...rows.map(r=>columns.map(c=>cell(r[c.key])).join(','))].join('\r\n');
  }
  function redact(value){return String(value??'')
    .replace(/("(?:password|secret|token|authorization|api[_-]?key)"\s*:\s*)"(?:\\.|[^"\\])*"/gi,'$1"[redacted]"')
    .replace(/(bearer\s+)\S+/gi,'$1[redacted]')
    .replace(/((?:password|secret|token|authorization|api[_-]?key)\s*[:=]\s*)[^\s,;}]+/gi,'$1[redacted]');}
  g.OperationsModel=Object.freeze({filter,sort,eligibility,observed,csv,redact,running,terminal});
})(globalThis);
