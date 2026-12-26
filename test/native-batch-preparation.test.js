import assert from "node:assert/strict";
import test from "node:test";
import { chmod, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { NativeLifecycleStore } from "../src/native/lifecycle-store.js";
import { NativeSnapshotManager } from "../src/native/snapshot-manager.js";

async function temporary(t) {
  const root = await mkdtemp(path.join(os.tmpdir(), "batch-check-"));
  t.after(() => rm(root, {recursive:true, force:true}));
  return root;
}

test("ready reads skip repeated migrations but reject a corrupt store", async t => {
  const events = [];
  const store = new NativeLifecycleStore({
    root:await temporary(t), durabilityObserver:event => events.push(event)
  });
  await store.initialize();
  const count = events.length;
  assert.ok(count > 0);
  await store.listContainers();
  await store.pendingOperations();
  assert.equal(events.length, count);
  await writeFile(store.statePath, "{bad");
  await assert.rejects(store.listContainers(), {code:"NATIVE_LIFECYCLE_STATE_CORRUPT"});
});

test("writer sessions exclude other stores and release after errors", async t => {
  const root=await temporary(t);
  const events=[];
  const first=new NativeLifecycleStore({root,durabilityObserver:event=>events.push(event)});
  const other=new NativeLifecycleStore({root,lockTimeoutMs:45,lockPollMs:5});
  await first.initialize();
  await other.initialize();
  events.length=0;
  await assert.rejects(first.withWriterSession(async()=>{
    await Promise.all(["one","two"].map(data=>first.appendLog("job",{data})));
    await assert.rejects(other.appendLog("job",{data:"foreign"}),e=>/LOCK/.test(e.code));
    throw Error("controlled failure");
  }), /controlled failure/);
  assert.equal(events.filter(x=>x==="lock-canonical-synced").length,1);
  await other.appendLog("job",{data:"released"});
  const log=await readFile(path.join(root,"lifecycle","logs","job.ndjson"),"utf8");
  assert.deepEqual(log.trim().split("\n").map(line=>JSON.parse(line).data),["one","two","released"]);
});

test("batch preparation is single use and parallel consumers never share writes",
  {skip:process.platform !== "linux"}, async t => {
    const root = await temporary(t);
    let calls=0;
    const mgr = new NativeSnapshotManager({root,
      contentStore:{async initialize(){},async verify(){return {path:"test"}}},
      extractor:{async extract({destination}){
        calls++;
        await writeFile(path.join(destination,"value"),"fresh");
        return {entries:1,uncompressedBytes:5};
      }}
    });
    const manifest={mediaType:"application/vnd.oci.image.manifest.v1+json",digest:"sha256:"+"1".repeat(64),size:2};
    const image={manifest,layers:[{mediaType:"application/vnd.oci.image.layer.v1.tar",digest:"sha256:"+"2".repeat(64),size:2}]};
    await mgr.prepareRootfs(image,null,true);
    await mgr.prepareRootfs(image,null,true);
    const [first,second]=await Promise.all(["one","two"].map(snapshotId=>mgr.createSnapshot({image,snapshotId,privateBatch:true})));
    assert.equal(first.prepared,true);
    assert.equal(calls,2);
    assert.notEqual(first.rootfsPath,second.rootfsPath);
    await writeFile(path.join(first.rootfsPath,"value"),"changed");
    assert.equal(await readFile(path.join(second.rootfsPath,"value"),"utf8"),"fresh");
    await mgr.prepareRootfs(image,null,true);
    const rw = await mgr.createSnapshot({image,snapshotId:"write",privateWritable:true});
    assert.equal(rw.copyMode,"private-container");
    await writeFile(path.join(rw.rootfsPath,"value"),"private");
    await assert.rejects(mgr.createSnapshot({image,snapshotId:"write",privateBatch:true}),
      {code:"NATIVE_SNAPSHOT_CONFLICT"});
    const base = await mgr.prepareRootfs(image);
    const cold = await mgr.createSnapshot({image,snapshotId:"fresh",privateWritable:true});
    // Only the test fixture parent must be writable to unlink its files.
    await chmod(base.rootfsPath,0o700);
    assert.equal(cold.copyMode,"private-container");
    assert.equal(await readFile(path.join(cold.rootfsPath,"value"),"utf8"),"fresh");
    await mgr.deleteSnapshot("one");
    assert.ok(await mgr.inspectSnapshot("two"));
  });
