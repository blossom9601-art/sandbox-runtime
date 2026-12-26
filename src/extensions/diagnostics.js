import {execFileSync} from 'node:child_process';
import {availableParallelism,freemem,platform} from 'node:os';
import {statfsSync,existsSync} from 'node:fs';
import {check} from './manifest.js';
import {eventQuery,readEvents} from '../container-query.js';

function finding(rule,severity,resource,evidence,description,impact,action,status='observed'){
  return {rule,severity,resource,evidence,description,impact,recommendedAction:action,status};
}
export function preflight(spec){
  const risks=[],target=spec.name;
  const add=(rule,...a)=>risks.push(finding(rule,a[0],target,...a.slice(1)));
  const image=spec.image.name;
  if(!/@sha256:[0-9a-f]{64}$/.test(image))add('IMAGE_UNPINNED','MEDIUM','mutable reference',
    'Image digest is not pinned','Future pulls may change the workload','Pin the verified manifest digest');
  if(!spec.security?.noNewPrivileges)add('PRIVILEGE','HIGH','noNewPrivileges not set',
    'Privilege escalation is not explicitly blocked','Larger process privileges','Set noNewPrivileges');
  const names=Object.keys(spec.env??{}).filter(x=>/secret|passw|token|private.?key|api.?key/i.test(x));
  if(names.length)add('SECRET_ENV','HIGH',{keys:names.length},'Sensitive environment names detected',
    'Secrets may appear in process metadata','Use vault references');
  if(spec.resources?.cpus>availableParallelism())add('CPU','HIGH',{available:availableParallelism()},'CPU request exceeds local capacity',
    'Scheduling pressure','Reduce the requested cores or select a larger host');
  const memory=/^([1-9][0-9]*)(MiB?|GiB?|[mg])$/i.exec(spec.resources?.memory??'128MiB');
  if(!memory)add('MEMORY','INFO',null,'Unsupported memory unit','Memory was not assessed','Specify MiB or GiB','unknown');
  else if(Number(memory[1])*1024**(/g/i.test(memory[2])?3:2)>freemem())
    add('MEMORY','HIGH','local free memory','Request exceeds current free memory','Possible admission failure','Check local capacity');
  if(platform()==='linux'&&!existsSync('/sys/fs/cgroup/cgroup.controllers'))
    add('CGROUP_V2','HIGH','unavailable','Local cgroup v2 not detected','Limits may be unavailable','Verify the target runtime host');
  try{
    const fs=statfsSync(process.cwd());
    if(fs.bavail*fs.bsize<128*1024*1024)add('DISK','HIGH','less than 128 MiB','Low free space on current filesystem','Write failure','Check image and volume filesystems');
    if(fs.files>0&&fs.ffree/fs.files<0.01)add('INODES','HIGH','under 1% free','Low free inodes','File creation failure','Review inode use');
  }catch{add('DISK','INFO',null,'Local filesystem not measured','Space unknown','Check target storage','unknown');}
  return {scope:'local-static',risks,unchecked:['remote-host','port-availability','network-overlap','mounts','SELinux','volume-deletion','dependencies']};
}

// Only fixed, read-only command vectors. Never forward container values or full inspect responses.
export function engineView(command,engine){
  check(['docker','podman'].includes(engine) && ['ps','plan','history','diagnose'].includes(command),'Unsupported engine view');
  function run(args){
    try{return execFileSync(engine,args,{encoding:'utf8',windowsHide:true,shell:false,timeout:8000,maxBuffer:2**20,stdio:['ignore','pipe','pipe']}).trim();}
    catch{throw Error(engine+' read-only CLI unavailable or failed');}
  }
  if(command==='history'){
    const end=Date.now(),start=end-86400000;
    const format=engine==='docker'?'{{json .}}':'json';
    const events=run(['events','--since',new Date(start).toISOString(),'--until',new Date(end).toISOString(),'--format',format]);
    return {engine,windowHours:24,events:events.split('\n').filter(Boolean).map(s=>{
      const e=JSON.parse(s);return {type:e.Type,action:e.Action??e.Status,time:e.time??e.Time};
    })};
  }
  const rows=run(['ps','-a','--format','{{.ID}}\t{{.Names}}\t{{.Status}}']).split('\n').filter(Boolean).map(x=>{
    const [id,name,status]=x.split('\t');return {id,name,status};
  });
  return {engine,readOnly:true,containers:rows,...(command==='plan'?{operations:[],scope:'current-inventory-only'}:{}),
    ...(command==='diagnose'?{attention:rows.filter(x=>/unhealthy|dead|restarting|exited \([1-9]/i.test(x.status))}:{})};
}
export async function journal(command,target,since,client,context){
  const range=/^([1-9]\d{0,4})([mhd])$/.exec(since??'24h');
  check(range,'Use --since <positive number>m|h|d');
  const cutoff=since?Date.now()-Number(range[1])*{m:60000,h:3600000,d:86400000}[range[2]]:0;
  const events=[];let page;
  do{
    page=await readEvents(client,context(),{...eventQuery(target,String(page?.nextAfter??0),'250'),afterHash:page?.nextHash});
    events.push(...page.events.filter(x=>Date.parse(x.occurredAt)>=cutoff));
  }while(page.hasMore&&page.nextAfter<5000);
  const base={target,through:page.nextAfter,truncated:page.hasMore};
  if(command==='history')return {...base,events};
  if(command==='diff')return {...base,scope:'lifecycle',previous:events.at(-2)??null,current:events.at(-1)??null};
  return {...base,observed:events.at(-1)?.to??null,failures:events.filter(x=>x.to==='failed'),
    scope:'lifecycle',integrity:'verified-prefix'};
}
