// Only bind capabilities present in the manifest. Unused imports are eliminated by rust-lld.
import { capabilities, codes, check } from './manifest.js';

const variants = Object.entries(codes).map(([key,value]) => [
  key.replace(/(^|\.)([a-z])/g, (_,dot,letter)=>letter.toUpperCase()),value
]);
const reads = {
  'event.read': ['event_code','sequence','exit_code'],
  'workload.info': ['running','allocated_mib','read_only'],
  'metrics.read': ['memory_mib','cpu_millis','pids'],
  'config.read': ['config']
};
export function bindings(apis) {
  check(Array.isArray(apis) && new Set(apis).size===apis.length &&
    apis.every(key=>capabilities.includes(key)), 'Unsupported SDK capabilities');
  const out = [
    '// Sandbox core Wasm ABI v1. Regenerate bindings if capabilities change.',
    '#![allow(dead_code)]',
    '#[derive(Copy, Clone)]',
    'pub enum HostError { Rejected }',
    'pub type HostResult = Result<(), HostError>;',
    '#[link(wasm_import_module = "sandbox")]',
    'extern "C" {',
    ...apis.map(key=>'    #[link_name = "'+key+'"] fn raw_'+key.replace('.','_')+'(value: i32) -> i32;'),
    '}'
  ];
  for(const key of apis){
    const fn=key.replace('.','_');
    if(Object.hasOwn(reads,key)) {
      for(const [i,label] of reads[key].entries()){
        out.push('pub fn '+label+'() -> Option<u32> {',
          '    let n = unsafe { raw_'+fn+'('+i+') };',
          '    if n < 0 { None } else { Some(n as u32) }','}');
      }
    } else {
      const health=key==='health.report';
      if(health)out.push('#[repr(u16)]','pub enum Health { Healthy = 0, Unhealthy = 1, Unknown = 2 }');
      out.push('pub fn '+fn+'(value: '+(health?'Health':'u16')+') -> HostResult {',
        '    match unsafe { raw_'+fn+'(value as i32) } {',
        '        0 => Ok(()), _ => Err(HostError::Rejected),','    }','}');
    }
  }
  if(apis.includes('event.read')){
    out.push('#[derive(Copy, Clone)]','#[repr(u16)]','pub enum Event {',
      ...variants.map(([label,n])=>'    '+label+' = '+n+','),'}',
      'pub fn event() -> Option<Event> {','    match event_code()? {',
      ...variants.map(([label,n])=>'        '+n+' => Some(Event::'+label+'),'),
      '        _ => None,','    }','}');
  }
  return out.join('\n')+'\n';
}

export const starter = `#![no_std]
mod sandbox;

#[no_mangle]
pub extern "C" fn handle() -> i32 {
    // An empty self-test has no event. Never forward a missing field as a code.
    let Some(kind) = sandbox::event() else { return 0 };
    match sandbox::log_write(kind as u16) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}
`;
