// SPDX-License-Identifier: Apache-2.0
// Optional, process-local, bounded stdout history. No file/terminal/socket in the
// container and no persistence across daemon restarts. This cannot remove every
// possible secret from arbitrary output. Grant readers only the workload's trust.
import {StringDecoder} from 'node:string_decoder';

const hidden='[redacted]';
const sensitive=/private key|begin openssh|pass(?:word|wd|phrase)?["'\s]*[:=]|authorization["'\s]*[:=]|bearer\s+|basic\s+|api[ _-]?key|token["'\s]*[:=]|access[_-]?key|secret["'\s]*[:=]|cookie["'\s]*[:=]|signature["'\s]*=|:\/\/[^/\s]+:[^/\s]+@|[?&](?:key|code)=|(?:sk-|gh[pousr]_|github_pat_)[A-Za-z0-9_-]{8,}|eyJ[A-Za-z0-9_-]{6,}\./i;
export class VolatileOutput {
  #lines=[]; #partial=''; #drop=false; #pem=false; #size=0; #truncated=false;
  #sanitized=false; #decoder=new StringDecoder('utf8'); #lost=false;
  #line(s) {
    let v=s.replace(/[\p{Cc}\p{Cf}]/gu,'');
    if(v!==s)this.#sanitized=true;
    if(/-----BEGIN /i.test(v))this.#pem=true;
    const hide=this.#drop||this.#pem||sensitive.test(v);
    if(/-----END /i.test(v))this.#pem=false;
    if(hide){this.#sanitized=true;v=hidden;}
    this.#lines.push(v);
    this.#size+=Buffer.byteLength(v)+1;
    while(this.#size>32768||this.#lines.length>500){
      this.#truncated=true;
      this.#size-=Buffer.byteLength(this.#lines.shift())+1;
    }
  }
  write(bytes) {
    const parts=this.#decoder.write(bytes).split('\n');
    for(let i=0;i<parts.length;i++){
      if(this.#partial.length+parts[i].length>4096){
        this.#drop=this.#truncated=true;
        this.#partial='';
      }else if(!this.#drop)this.#partial+=parts[i];
      if(i+1!==parts.length){
        this.#line(this.#partial);this.#partial='';this.#drop=false;
      }
    }
  }
  finish(){
    const s=this.#partial+this.#decoder.end();
    if(s||this.#drop)this.#line(s);
    this.#partial='';
  }
  lost(){this.#lost=true;}
  read(lines) {
    if(this.#lost)return null;
    return {text:this.#lines.slice(-lines).join('\n'),truncated:this.#truncated||this.#lines.length>lines,
      sanitized:this.#sanitized,completeLinesOnly:true,channel:'stdout'};
  }
}
