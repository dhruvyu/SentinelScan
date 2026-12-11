"""Publish a bounded, hash-only CIRCL snapshot. No sample or attachment retrieval."""
import argparse, hashlib, json, os, re, time, urllib.request
from pathlib import Path
BASE='https://www.circl.lu/doc/misp/feed-osint/'
UUID=re.compile(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\Z')
HASH=re.compile(r'[0-9a-fA-F]{64}\Z')
MAX_HASHES=30000; MAX_EVENTS=60; MAX_BYTES=8*1024*1024
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*args,**kw): return None

def read_json(name):
 if name!='manifest.json' and not (name.endswith('.json') and UUID.fullmatch(name[:-5])): raise ValueError('Invalid metadata path')
 req=urllib.request.Request(BASE+name,headers={'Accept':'application/json','User-Agent':'SentinelScan metadata publisher/27'})
 with urllib.request.build_opener(NoRedirect()).open(req,timeout=20) as response:
  data=response.read(MAX_BYTES+1)
 if len(data)>MAX_BYTES: raise ValueError('Metadata too large')
 return json.loads(data)

def allowed_tags(node):
 tags=node.get('Tag',[])
 if not isinstance(tags,list): return False
 for tag in tags:
  if not isinstance(tag,dict): return False
  name=str(tag.get('name','')).lower()
  if name.startswith('tlp:') and name not in ('tlp:white','tlp:clear'): return False
 return True

def extract(event, expected):
 e=event.get('Event',{})
 if not isinstance(e,dict) or e.get('uuid')!=expected: raise ValueError('Event UUID mismatch')
 if not allowed_tags(e): return set()
 attrs=e.get('Attribute',[])
 if not isinstance(attrs,list): raise ValueError('Invalid attributes')
 objects=e.get('Object',[])
 if not isinstance(objects,list): raise ValueError('Invalid objects')
 attrs=list(attrs)
 for obj in objects:
  if isinstance(obj,dict) and obj.get('name') in ('file','file-hash') and allowed_tags(obj) and obj.get('deleted') in (None,False,0,'0','false'):
   members=obj.get('Attribute',[])
   if isinstance(members,list): attrs.extend(members)
 out=set()
 for a in attrs:
  if not isinstance(a,dict): continue
  if a.get('type') not in ('sha256','filename|sha256') or a.get('to_ids') not in (True,1,'1','true') or a.get('deleted') not in (None,False,0,'0','false') or not allowed_tags(a): continue
  h=a.get('value')
  if isinstance(h,str) and a.get('type')=='filename|sha256': h=h.rsplit('|',1)[-1] if '|' in h else None
  if isinstance(h,str) and HASH.fullmatch(h): out.add(h.lower())
 return out

def build(fetch=read_json, now=None):
 now=int(time.time()*1000) if now is None else now
 manifest=fetch('manifest.json')
 if not isinstance(manifest,dict): raise ValueError('Invalid manifest')
 candidates=[]
 for key,meta in manifest.items():
  if not isinstance(key,str) or not UUID.fullmatch(key) or not isinstance(meta,dict): continue
  try: stamp=int(meta.get('timestamp',0))
  except (ValueError,TypeError): continue
  if now//1000-90*86400 <= stamp <= now//1000+300: candidates.append((stamp,key))
 candidates.sort(reverse=True); hashes=set()
 print(f'Manifest entries: {len(manifest)}; recent candidates: {len(candidates)}; examining up to {MAX_EVENTS}',flush=True)
 examined=0; matched=0
 for _,uid in candidates[:MAX_EVENTS]:
  found=extract(fetch(uid+'.json'),uid); examined+=1; matched+=bool(found); hashes.update(found)
  if len(hashes)>MAX_HASHES: raise ValueError('Hash capacity exceeded; not publishing truncated list')
 print(f'Events examined: {examined}; events with eligible hashes: {matched}; unique hashes: {len(hashes)}',flush=True)
 if not hashes: raise ValueError('No eligible SHA-256 indicators; existing snapshot retained')
 snapshot={'schema':1,'source':'CIRCL OSINT','license':'CC-BY-4.0','generated':now,'hashes':sorted(hashes)}
 canonical=json.dumps([snapshot[k] for k in ('schema','source','license','generated','hashes')],separators=(',',':'),ensure_ascii=True).encode()
 snapshot['digest']=hashlib.sha256(canonical).hexdigest();return snapshot

def main():
 p=argparse.ArgumentParser();p.add_argument('output',type=Path);args=p.parse_args();s=build();out=args.output
 if out.exists():
  prev=json.loads(out.read_text());
  if prev.get('generated',0)>=s['generated']: raise ValueError('Existing snapshot is newer or equal')
 out.parent.mkdir(parents=True,exist_ok=True);tmp=out.with_suffix('.tmp');tmp.write_text(json.dumps(s,separators=(',',':'))+'\n');os.replace(tmp,out);print(f"Published {len(s['hashes'])} indicators")
if __name__=='__main__':main()
