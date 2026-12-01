import argparse, os, pathlib, platform, subprocess, tempfile, threading, queue, time, hashlib, re, shutil
parser=argparse.ArgumentParser(description='Verify release CLI folder recovery after process termination')
parser.add_argument('--binary', type=pathlib.Path, required=True, help='Path to a release CLI binary built without test features')
parser.add_argument('--temp-dir', type=pathlib.Path, help='Parent directory on a supported persistent source filesystem')
options=parser.parse_args(); binary=options.binary.resolve(); env=os.environ.copy(); env['DROPSITE_PASSPHRASE']='review-release-passphrase'
base=pathlib.Path(tempfile.mkdtemp(prefix='folder-release-',dir=options.temp_dir)); procs=[]
print('platform:',platform.platform(),'binary:',binary,'test directory:',base,flush=True)
def run(*args):
 p=subprocess.run([str(binary),*map(str,args)],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=180)
 if p.returncode: raise RuntimeError(f'{args[0]} exit {p.returncode}: {p.stdout} {p.stderr}')
 return p.stdout
class Live:
 def __init__(self,*args):
  self.p=subprocess.Popen([str(binary),*map(str,args)],env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,bufsize=1); procs.append(self.p); self.q=queue.Queue(); self.log=[]
  for label,stream in [('out',self.p.stdout),('err',self.p.stderr)]:
   threading.Thread(target=self.read,args=(label,stream),daemon=True).start()
 def read(self,label,stream):
  for line in stream:
   self.log.append((label,line.strip())); self.q.put((label,line.strip()))
 def until(self,predicate,timeout=180):
  deadline=time.monotonic()+timeout
  while time.monotonic()<deadline:
   try: label,line=self.q.get(timeout=min(2,deadline-time.monotonic()))
   except queue.Empty:
    if self.p.poll() is not None: raise RuntimeError(f'process exited {self.p.returncode}: {self.log[-20:]}')
    continue
   result=predicate(label,line)
   if result: return result
  raise RuntimeError(f'timed out: {self.log[-20:]}')
 def kill(self):
  if self.p.poll() is None: self.p.kill()
  self.p.wait(timeout=10)
def line(prefix): return lambda _,s:s if s.startswith(prefix) else None
def fields(s): return dict(x.split('=',1) for x in s.split() if '=' in x)
def listen(profile,receive=None,extra=()):
 args=['listen','--data-dir',profile,'--loopback','--timeout-secs','300',*extra]
 if receive: args+=['--receive-dir',receive]
 p=Live(*args); ticket=p.until(line('TICKET='),30).split('=',1)[1]; return p,ticket
try:
 sender=base/'sender'; receiver=base/'receiver'; receive=base/'receive'; source=base/'source'; receive.mkdir(); source.mkdir(); (source/'nested').mkdir()
 for d,label in [(sender,'release-sender'),(receiver,'release-receiver')]: run('init','--data-dir',d,'--label',label)
 peer,ticket=listen(receiver,extra=['--auto-accept']); run('pair','--data-dir',sender,'--ticket',ticket,'--auto-accept','--loopback'); peer.until(line('PAIRED='),30); peer.kill()
 # Incompressible data and several entries exercise partial-file and intact-file repair.
 small=source/'nested/small.bin'; small.write_bytes(os.urandom(2*1024*1024)); large=source/'payload.bin'
 with large.open('wb') as f:
  for i in range(256): f.write(os.urandom(1024*1024))
 total=large.stat().st_size+small.stat().st_size
 peer,ticket=listen(receiver,receive,extra=['--test-auto-accept-transfers'])
 send=Live('send','--data-dir',sender,'--ticket',ticket,'--folder',source,'--loopback','--timeout-secs','300')
 offer=peer.until(line('TRANSFER_OFFER'),90); print('offer:',offer,flush=True)
 # A release binary must still await consent despite the test-only flag.
 time.sleep(1)
 if any('TRANSFER_PROGRESS' in s for _,s in send.log): raise RuntimeError('release accepted offer without user consent')
 peer.p.stdin.write('y\n'); peer.p.stdin.flush()
 def progress(_,s):
  m=re.match(r'TRANSFER_PROGRESS bytes=(\d+)/(\d+)',s)
  return int(m.group(1)) if m and int(m.group(1))>=2*1024*1024 else None
 sent=send.until(progress,180); send.kill(); peer.kill(); print('killed after sender progress bytes:',sent,flush=True)
 def retained(profile,rec=None):
  args=['resumable','--data-dir',profile,'--loopback'];
  if rec: args+=['--receive-dir',rec]
  return [x for x in run(*args).splitlines() if x.startswith('RESUMABLE ')]
 s=retained(sender); r=retained(receiver,receive); print('sender retained:',s,'receiver retained:',r,flush=True)
 if len(s)!=1 or len(r)!=1: raise RuntimeError('expected exactly one retained transfer at each endpoint')
 sid=fields(s[0])['id']; rid=fields(r[0])['id']; assert sid==rid
 peer,ticket=listen(receiver,receive); retry=run('retry','--data-dir',sender,'--id',sid,'--ticket',ticket,'--loopback','--timeout-secs','300'); print('retry:',retry.strip(),flush=True)
 repaired=peer.until(line('RESUME_PAYLOAD_BYTES'),30); completed=peer.until(line('TRANSFER_COMPLETED'),30); print(repaired,completed,flush=True); peer.kill()
 n=int(fields(repaired)['bytes']); assert 0<n<total,(n,total)
 def digest(p):
  h=hashlib.sha256()
  with p.open('rb') as f:
   for block in iter(lambda:f.read(1024*1024),b''): h.update(block)
  return h.hexdigest()
 for src in (small,large):
  dst=receive/source.name/src.relative_to(source); a,b=digest(src),digest(dst); print('sha256',src.relative_to(source),a,b,flush=True); assert a==b
 assert not retained(sender) and not retained(receiver,receive)
 print('PASS total_bytes=',total,'repair_bytes=',n,'release consent required; processes killed and restarted on loopback',flush=True)
finally:
 for p in procs:
  if p.poll() is None: p.kill(); p.wait()
 shutil.rmtree(base,ignore_errors=True)
