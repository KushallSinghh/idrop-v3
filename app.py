import os, secrets, time, threading
from pathlib import Path
from flask import Flask, request, jsonify, send_file, render_template_string, abort
from werkzeug.utils import secure_filename
from hmac import compare_digest

app=Flask(__name__)
SENDER=os.environ.get('IDROP_SENDER_KEY','')
RECEIVER=os.environ.get('IDROP_RECEIVER_KEY','')
if not SENDER or not RECEIVER or SENDER==RECEIVER:
    raise RuntimeError('Set different IDROP_SENDER_KEY and IDROP_RECEIVER_KEY environment variables')
ROOT=Path(os.environ.get('IDROP_STORAGE','/tmp/idrop-files'))
ROOT.mkdir(parents=True,exist_ok=True)
MAX_MB=int(os.environ.get('IDROP_MAX_MB','15'))
app.config['MAX_CONTENT_LENGTH']=MAX_MB*1024*1024
LOCK=threading.Lock()
TTL=3600

def authorized(expected):
    token=request.headers.get('X-iDrop-Key','')
    return bool(token) and compare_digest(token,expected)

def entries():
    with LOCK:
        for p in ROOT.glob('*.bin'):
            try:
                if time.time()-p.stat().st_mtime>TTL:
                    p.unlink(missing_ok=True)
                    p.with_suffix('.name').unlink(missing_ok=True)
            except OSError: pass

def valid_id(fid):
    return len(fid)==32 and all(c in '0123456789abcdef' for c in fid)

PAGE='''<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><meta charset="utf-8"><title>iDrop Anywhere</title><style>body{font:16px system-ui;background:#0b1020;color:#edf3ff;margin:0;padding:24px}main{max-width:500px;margin:7vh auto;background:#172039;padding:25px;border-radius:20px}input,button{font:inherit;box-sizing:border-box;width:100%;padding:14px;margin:8px 0;border-radius:10px}input{background:#0b1020;color:white;border:1px solid #4d6085}button{background:#4c87ff;color:white;border:0;font-weight:bold}progress{width:100%;height:18px}small{color:#afbfdb}</style></head><body><main><h1>📲 iDrop Anywhere</h1><p>Send photos and files to your Windows PC from any network.</p><label>Sender key (save on this iPhone)</label><input id="key" type="password" autocomplete="off" placeholder="Paste your sender key"><button id="save">Save key on this device</button><hr><input id="files" type="file" accept="image/*,video/*,.pdf" multiple><button id="send">Send to Windows</button><progress id="bar" value="0" max="100"></progress><p id="status">Ready</p><small>Use only with your private relay. Files are temporarily stored on the server until Windows downloads them. Do not send sensitive files in this prototype.</small></main><script>const $=id=>document.getElementById(id);$('key').value=localStorage.getItem('idrop_key')||'';$('save').onclick=()=>{localStorage.setItem('idrop_key',$('key').value.trim());$('status').textContent='Key saved on this device'};$('send').onclick=async()=>{const fs=[...$('files').files],key=$('key').value.trim();if(!key||!fs.length){$('status').textContent='Enter sender key and select files';return}localStorage.setItem('idrop_key',key);$('send').disabled=true;for(let i=0;i<fs.length;i++){const f=fs[i];$('status').textContent=`Sending ${i+1}/${fs.length}: ${f.name}`;try{await new Promise((resolve,reject)=>{const x=new XMLHttpRequest();x.open('POST','/api/upload');x.setRequestHeader('X-iDrop-Key',key);x.upload.onprogress=e=>{if(e.lengthComputable)$('bar').value=Math.round(e.loaded/e.total*100)};x.onload=()=>x.status===200?resolve():reject(new Error('HTTP '+x.status+' '+x.responseText));x.onerror=()=>reject(new Error('Network error'));const d=new FormData();d.append('file',f,f.name);x.send(d)});}catch(e){$('status').textContent='Upload failed: '+e.message;$('send').disabled=false;return}}$('status').textContent=`Uploaded ${fs.length} file(s). Waiting for Windows receiver.`;$('send').disabled=false};</script></body></html>'''

@app.get('/')
def home(): return render_template_string(PAGE)

@app.get('/health')
def health(): return jsonify(ok=True)

@app.post('/api/upload')
def upload():
    if not authorized(SENDER): abort(401)
    entries()
    f=request.files.get('file')
    if not f or not f.filename: abort(400)
    name=secure_filename(f.filename)[:180] or 'upload.bin'
    fid=secrets.token_hex(16)
    path=ROOT/(fid+'.bin')
    with LOCK:
        f.save(path)
        (ROOT/(fid+'.name')).write_text(name,encoding='utf-8')
    return jsonify(id=fid,name=name)

@app.get('/api/files')
def list_files():
    if not authorized(RECEIVER): abort(401)
    entries()
    with LOCK:
        items=[]
        for p in ROOT.glob('*.bin'):
            namefile=p.with_suffix('.name')
            if namefile.exists(): items.append(dict(id=p.stem,name=namefile.read_text(encoding='utf-8'),size=p.stat().st_size))
    return jsonify(files=items)

@app.get('/api/files/<fid>')
def download(fid):
    if not authorized(RECEIVER): abort(401)
    if not valid_id(fid): abort(404)
    p=ROOT/(fid+'.bin')
    if not p.exists(): abort(404)
    return send_file(p,as_attachment=True,download_name=(ROOT/(fid+'.name')).read_text(encoding='utf-8'),mimetype='application/octet-stream')

@app.delete('/api/files/<fid>')
def delete(fid):
    if not authorized(RECEIVER): abort(401)
    if not valid_id(fid): abort(404)
    with LOCK:
        (ROOT/(fid+'.bin')).unlink(missing_ok=True)
        (ROOT/(fid+'.name')).unlink(missing_ok=True)
    return jsonify(ok=True)

@app.errorhandler(413)
def too_big(e): return jsonify(error='File exceeds upload limit'),413
