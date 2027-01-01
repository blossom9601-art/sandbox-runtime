import { CrunBackend } from "../src/native/backend/crun-backend.js";
import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";

const root = path.resolve('test-crun');
const id = "race-101";
const missing = (name) => "error opening file '" + path.join(root, name, 'status') + "': No such file or directory\n";
for (const [label,fields,recognized] of [
  ["confirmed missing status", {}, true],
  ["another workload", {stderr:missing("other")}, false],
  ["extra output", {stderr:missing(id)+"unrelated failure"}, false],
  ["timeout", {killed:true}, false],
  ["no exit code", {code:null}, false],
  ["truncated", {code:"ERR_CHILD_PROCESS_STDIO_MAXBUFFER"}, false],
  ["permission denied", {stderr:"Permission denied"}, false],
  ["nonstandard error", {code:2}, false],
  ["interrupted", {signal:"SIGKILL"}, false],
  ["generic absence", {stderr:"no such container"}, false],
  ["executable missing", {code:"ENOENT"}, false],
]) {
  test("crun never treats a failed signal as success: "+label, async()=>{
    const operations=[];
    const backend=new CrunBackend({root,executable:process.execPath,executor:async (_file,args)=>{
      operations.push(args[2]);
      throw Object.assign(new Error("failure"),{stderr:missing(id),code:1,signal:null},fields);
    }});
    await assert.rejects(backend.kill(id,"SIGTERM"),e=>{
      assert.equal(e.details.operation,"kill");
      assert.equal(e.details.signalStatusDisappeared===true,recognized);
      assert.notEqual(e.code,"CRUN_CONTAINER_NOT_FOUND");
      assert.equal(JSON.stringify(e.details).includes(root),false);
      return true;
    });
    assert.deepEqual(operations,["kill"]);
  });
}
