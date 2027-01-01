#!/usr/bin/python3 -I
"""Sandbox Workspace Linux desktop. GTK and WebKitGTK, never a privileged renderer."""
import os,sys,ssl,hashlib,socket,json,subprocess,concurrent.futures,stat,struct
from pathlib import Path

def _configure_compositing(env, devices=Path("/dev")):
    # WebKitGTK can leave a single-colour frame on X11 software displays.
    # Scope this to our own launch and honour explicit WebKit choices.
    if "WEBKIT_DISABLE_COMPOSITING_MODE" in env or "WEBKIT_FORCE_COMPOSITING_MODE" in env:
        return
    software = env.get("LIBGL_ALWAYS_SOFTWARE", "").strip().lower() in {"1", "true", "yes", "on"}
    if not software:
        if not env.get("DISPLAY") or env.get("WAYLAND_DISPLAY"):
            return
        if env.get("GDK_BACKEND", "x11").split(",")[0] != "x11":
            return
        try:
            nodes = [devices / "dxg", devices / "nvidia0", *(devices / "dri").glob("renderD*")]
            if any(node.is_char_device() and os.access(node, os.R_OK | os.W_OK) for node in nodes):
                return
        except OSError:
            return
    env["WEBKIT_DISABLE_COMPOSITING_MODE"] = "1"


_configure_compositing(os.environ)
import gi
gi.require_version('Gtk','3.0')
gi.require_version('WebKit2','4.1')
from gi.repository import Gtk, WebKit2 as W, GLib, Gio
root=Path(__file__).resolve().parents[1]
if os.getuid()==0:sys.exit("Run the desktop as a regular user.")
os.umask(0o077)
local=(root/'bin/sandbox.js').exists()
title='Sandbox Runtime' if local else 'Stackliner'
GLib.set_application_name(title)
uri=(root/'src/console/index.html').as_uri()
origin=uri.split('/console/')[0]+'/console/'
win=Gtk.Window(title=title)
win.set_default_size(1280,800)
win.set_icon_from_file(str(root/'desktop/icon.png'))
win.connect('destroy',lambda *_:Gtk.main_quit())
manager=W.UserContentManager()
ctx=W.WebContext.new()
ctx.set_sandbox_enabled(True)
view=W.WebView(web_context=ctx,user_content_manager=manager)
view.get_settings().set_enable_developer_extras(False)
view.get_settings().set_allow_file_access_from_file_urls(False)
view.get_settings().set_allow_universal_access_from_file_urls(False)
view.connect('permission-request',lambda v,r:(r.deny(),True)[1])
view.connect('create',lambda *_:None)
view.connect('close',lambda *_:win.close())
view.connect('context-menu',lambda *_:True)
win.add(view)
def policy(v,p,t):
    if t==W.PolicyDecisionType.NEW_WINDOW_ACTION:
        p.ignore();return True
    if t==W.PolicyDecisionType.NAVIGATION_ACTION:
        url=p.get_navigation_action().get_request().get_uri()
        if (local and url.split('#')[0]!=uri) or (not local and not url.startswith(origin)):
            p.ignore();return True
    return False
view.connect('decide-policy',policy)
def call(*argv):
    proc=subprocess.run([str(root/'runtime/node/node'),str(root/'bin/sandbox.js'),*argv,'--json'],cwd=root,timeout=40,capture_output=True,
        env={'PATH':'/usr/bin:/bin','HOME':str(Path.home()),'LANG':'C.UTF-8','SANDBOX_HOME':str(Path.home()/'.sandbox-ce')})
    result=proc.stdout.decode('utf-8','replace')
    return dict(ok=proc.returncode==0,data=result,exitCode=proc.returncode,error=proc.stderr.decode('utf-8','replace')[:320])
def operator(action,name=''):
    try:
        endpoint=Path('/run/sandbox-desktop/owner.sock')
        for folder in endpoint.parents:
            info=folder.lstat()
            if info.st_uid!=0 or not stat.S_ISDIR(info.st_mode) or info.st_mode&0o022:
                raise ValueError('Untrusted runtime directory')
        meta=endpoint.lstat()
        if not stat.S_ISSOCK(meta.st_mode) or meta.st_uid not in (0,os.getuid()) or meta.st_mode&0o007:
            raise ValueError('Untrusted runtime socket')
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(35)
            sock.connect(str(endpoint))
            if struct.unpack('3i',sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]!=0:
                raise ValueError('Untrusted service user')
            sock.sendall(json.dumps(dict(action=action,name=name)).encode()+b'\n')
            return json.loads(sock.makefile('rb').read(3*1024*1024))
    except Exception:
        return {'ok':False,'data':None,'error':'SANDBOX_NATIVE_RUNTIME_UNAVAILABLE','exitCode':3}
def invoke(action,p):
    if action=='wasmCheckpointExample':
        p=subprocess.run([str(root/'bin/desktop-job'),'wasm','checkpoint-example','--json'],capture_output=True,timeout=85)
        return dict(ok=p.returncode==0,data=p.stdout.decode(),error=p.stderr.decode()[:250])
    if action=='bootstrap':
        data={a:operator(a) for a in ['workloads','images','volumes','networks']}
        doc=call('doctor')
        report=json.loads(doc['data'] or '{}')
        live=operator('doctor')
        report['nativeRuntime']=(live.get('data') or {}).get('nativeRuntime',{'available':False})
        report['runtimes']=[report['nativeRuntime']]
        data.update(doctor={'ok':True,'data':report},membership=call('management','status'),
                    secrets=call('secret','ls'),wasmEvidence=call('wasm','verify'))
        return data
    if action in ('inspectContainer','containerLogs'):
        return operator(action,p.get('name'))
    if action=='lifecycle' and p.get('operation')=='stop':
        value=operator('stop',p.get('name'))
        if not value.get('ok'):raise ValueError('STOP_FAILED')
        return value
    if action in ('inspectWasm','runWasm'):
        profile=p.get('profile')
        if p.get('artifactPath')!=selected or not selected or profile not in ('ai-untrusted','verified-function'):raise ValueError("WASM_SELECTION_INVALID")
        args=['wasm','inspect' if action=='inspectWasm' else 'run',selected,'--profile',profile]
        if action=='runWasm':args+=['--expected-digest',p['expectedDigest']]
        r=call(*args)
        if not r['ok']:raise ValueError(r['error'] or 'WASM_RUN_FAILED')
        return {'result':r['data']}
    if action=='runDiagnostics':return call('doctor')
    if action=='executeCli':
        import shlex
        parts=shlex.split(p.get('command',''))
        if parts[:1]==['sandbox']:parts=parts[1:]
        for args,op in [(['ps'],'workloads'),(['image','list'],'images'),(['volume','list'],'volumes'),(['network','list'],'networks'),(['doctor'],'doctor')]:
            if parts==args:return {'output':json.dumps(operator(op)['data'],indent=2),'exitCode':0}
    raise ValueError('UNSUPPORTED_OPERATION')
pool=concurrent.futures.ThreadPoolExecutor(max_workers=2)
selected=None
def deliver(value):
    if view.get_uri()==uri:
        js='window.__desktopReply('+json.dumps(value,ensure_ascii=True)+')'
        view.evaluate_javascript(js,-1,None,None,None,None,None)
    return False
def request(_,res):
    global selected
    if view.get_uri()!=uri:return
    text=res.get_js_value().to_string()
    if len(text)>131072:return
    req=json.loads(text)
    action=req['action']
    reply={'id':req['id']}
    if action in ['selectWasmArtifact','selectWasmExample']:
        chosen=None
        if action=='selectWasmArtifact':
            chooser=Gtk.FileChooserNative.new('WebAssembly',win,Gtk.FileChooserAction.OPEN,None,None)
            filt=Gtk.FileFilter();filt.add_pattern('*.wasm');chooser.add_filter(filt)
            if chooser.run()==Gtk.ResponseType.ACCEPT:chosen=chooser.get_filename()
            chooser.destroy()
        else:chosen=str(root/'examples/hello.wasm')
        if chosen:selected=chosen
        deliver(dict(reply,ok=True,data={'path':chosen}))
        return
    def done(future):
        try:result=dict(reply,ok=True,data=future.result())
        except ValueError as err:result=dict(reply,ok=False,error=str(err)[:320])
        except Exception:result=dict(reply,ok=False,error="DESKTOP_ACTION_FAILED")
        GLib.idle_add(deliver,result)
    pool.submit(invoke,action,req.get('payload') or {}).add_done_callback(done)
if local:
    manager.register_script_message_handler('desktop')
    manager.connect('script-message-received::desktop',request)
    manager.add_script(W.UserScript.new("""
    (()=>{const listeners=[]; window.chrome={webview:{
      postMessage:v=>window.webkit.messageHandlers.desktop.postMessage(JSON.stringify(v)),
      addEventListener:(ev,cb)=>{if(ev==='message')listeners.push(cb)}
    }};window.__desktopReply=data=>listeners.forEach(cb=>cb({data}));})();""",W.UserContentInjectedFrames.TOP_FRAME,W.UserScriptInjectionTime.START,None,None))
def main():
    win.show_all();view.load_uri(uri);Gtk.main()
if __name__=='__main__':main()
