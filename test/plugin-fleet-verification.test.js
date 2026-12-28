import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {bundle,createFleetVerifier,digest} from '../src/extensions/manifest.js';

const keypair=()=>{
  const {privateKey,publicKey}=generateKeyPairSync('ed25519');
  return {privateKey,key:publicKey.export({type:'spki',format:'pem'})};
};
const base=bundle('examples/plugins/container-audit/container-audit.wasm');
const record=(pair,i)=>{
  const r=structuredClone(base);
  r.manifest.metadata.name='audit-'+i;
  r.manifest.spec.security.requireSignature=true;
  const b=Buffer.concat([Buffer.from(r.bytes,'base64'),Buffer.from([0,3,1,120,i])]);
  r.bytes=b.toString('base64');r.hash=digest(b);
  r.signature=sign(null,Buffer.from(JSON.stringify(['sandbox.plugin/v1',r.manifest,r.hash])),pair.privateKey).toString('base64');
  return r;
};

test('128 different modules under one public key still authenticate every record',()=>{
  const verify=createFleetVerifier(),pair=keypair(),seen=new Set();
  for(let i=0;i<128;i++){
    const r=record(pair,i);
    seen.add(r.hash);
    assert.equal(digest(verify(r,pair.key)),r.hash);
    assert.throws(()=>verify({...r,signature:'AAAA'},pair.key),/Signature/);
  }
  assert.equal(seen.size,128);
});

test('a repeated PEM never skips the manifest, grants or binary check',()=>{
  const verify=createFleetVerifier(),pair=keypair(),x=record(pair,1);
  verify(x,pair.key);
  const y=structuredClone(x);
  y.manifest.spec.permissions.hostFunctions.pop();
  assert.throws(()=>verify(y,pair.key));
  assert.throws(()=>verify({...x,bytes:base.bytes},pair.key),/digest/);
  assert.throws(()=>verify(x,null),/pinned/);
  verify(x,pair.key);
});

test('a key change or malformed key cannot fall back to a previous signer',()=>{
  const a=keypair(),b=keypair(),verify=createFleetVerifier();
  const x=record(a,1),y=record(b,2);
  verify(x,a.key);
  assert.throws(()=>verify(y,'invalid'));
  assert.throws(()=>verify(x,b.key),/Signature/);
  verify(y,b.key);
  assert.throws(()=>verify(y,a.key),/Signature/);
  verify(x,a.key);
  const mutable=Buffer.from(a.key);
  verify(x,mutable);
  Buffer.from(b.key).copy(mutable);
  assert.throws(()=>verify(x,mutable),/Signature/);
});
