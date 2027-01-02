// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import {VolatileOutput} from '../src/native/volatile-output.js';
test('volatile stdout masks hints across chunks and does not reveal partial records',()=>{
 const v=new VolatileOutput();
 v.write(Buffer.from('ok\n{"pass'));
 assert.equal(v.read(8).text,'ok');
 const b=Buffer.from('word":"fixture-value"}\n한글\n-----BEGIN EXAMPLE-----\nbody\n-----END EXAMPLE-----\nbye');
 for(const x of b)v.write(Buffer.of(x));
 assert.equal(v.read(8).text,'ok\n[redacted]\n한글\n[redacted]\n[redacted]\n[redacted]');
 v.finish();
 assert.equal(v.read(1).text,'bye');assert.equal(v.read(8).sanitized,true);
 v.lost();assert.equal(v.read(8),null);
});
test('long entries are dropped in full and retained output is bounded',()=>{
 const v=new VolatileOutput();
 v.write(Buffer.from('hide'.repeat(8000)+'\nok\n'));
 assert.equal(v.read(3).text,'[redacted]\nok');
 v.write(Buffer.from(('x'.repeat(4095)+'\n').repeat(501)));
 assert.ok(Buffer.byteLength(v.read(500).text)<=32768);
 assert(v.read(500).truncated);
});
