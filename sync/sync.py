#!/usr/bin/env python3
"""Daily price sync for Fareed. Reads El-Bokhary public price feed, writes:
 - prices.bin          (encrypted for the private calculator app; only the app can open it)
 - catalog-prices.json (public selling prices for the catalog / website, selling prices only)
 - state.enc           (encrypted memory of last good run)
Secret FC_CONFIG (env) holds private settings. Never prints prices."""
import os,sys,re,json,hmac,hashlib,struct,time,urllib.request,datetime,base64
from collections import Counter
HERE=os.path.dirname(os.path.abspath(__file__)); ROOT=os.path.dirname(HERE)
B='https://firestore.googleapis.com/v1/projects/elbokhary-b33c3/databases/(default)/documents/system/'
FORCE=os.environ.get('FORCE')=='1'
# --- Halim house price lists (live, scraped daily; same markup the worker feed reads)
HALIM=[('argeville','أرجيفيل Argeville'),('givaudan','جيفودان Givaudan'),('mane','مان MANE'),
       ('technicoflor','تكنيكو فلور TechnicoFlor'),('luzi','لوزي LUZI'),('bell','بيل Bell'),
       ('general-aromatic','جنرال أروماتيك General Aromatic'),('aromatic','أروماتك Aromatic'),
       ('essences-parfums','إيسنسز آند بارفان Essences & Parfums'),('sfa','إس إف إيه SFA'),
       ('romessence','روميسنس Romessence'),('lutus','لوتس LUTUS')]
HALIM_UA='Mozilla/5.0 (compatible; FareedPriceFeed/1.0)'
HALIM_URL='https://halimperfumes.com/en/brands/%s/'
def hpage(slug):
    req=urllib.request.Request(HALIM_URL%slug,headers={'User-Agent':HALIM_UA})
    # Two tries at 15s: a stalled supplier page must not eat the job's budget
    # (12 pages x 3 x 45s cancelled a real run at the 10-minute limit on 2026-12-15).
    for a in range(2):
        try:
            with urllib.request.urlopen(req,timeout=15) as r: return r.read().decode('utf8','replace')
        except Exception: time.sleep(2)
    return None
def hrows(h):
    out=[]
    for b in re.findall(r'<li class="orow"[\s\S]*?</li>',h or ''):
        p=re.search(r'data-p="(\d+)"',b); nm=re.search(r'<small[^>]*>([^<]*)</small>',b)
        if not(p and nm): continue
        v=int(p.group(1))
        if v<=0 or v>500000: continue
        br=re.search(r'data-x="([^"]*)"',b); cd=re.search(r'<code>([^<]*)</code>',b)
        out.append([cd.group(1).strip() if cd else '',nm.group(1).strip(),br.group(1).strip() if br else '',v])
    return out
def halim_all(st):
    prevh=(st or {}).get('halim',{}); got={}; bad=[]
    for slug,_ in HALIM:
        r=hrows(hpage(slug)); old=prevh.get(slug) or []
        if not r or (len(old)>=100 and len(r)<len(old)*0.7):
            bad.append(slug); r=old
        got[slug]=r
        time.sleep(1.2)
    return got,bad
# Section headings and pricing notes in the supplier lists are not oils. Proven on the
# live feeds: one row of the 4,330 Bokhary items and none of the 5,237 Halim rows.
# Never key on price or on a '-' code: real oils carry both.
NOTE_RE=re.compile(r'^(?:اسعار|أسعار)|(?:^|[\s(])كيلو(?:[\s)]|$)|^ملاحظ')
def is_note(nm): return bool(NOTE_RE.search(str(nm or '').strip()))
def val(v):
    for k in ('stringValue','integerValue','doubleValue','booleanValue','timestampValue'):
        if k in v: return int(v[k]) if k=='integerValue' else (float(v[k]) if k=='doubleValue' else v[k])
    if 'nullValue' in v: return None
    if 'arrayValue' in v: return [val(x) for x in v['arrayValue'].get('values',[])]
    if 'mapValue' in v: return {k:val(x) for k,x in v['mapValue'].get('fields',{}).items()}
def get(doc):
    last=None
    for a in range(3):
        try:
            with urllib.request.urlopen(B+doc,timeout=60) as r: d=json.load(r)
            return {k:val(v) for k,v in d['fields'].items()}
        except Exception as e: last=e; time.sleep(3)
    raise SystemExit('FEED_ERROR '+doc+' '+type(last).__name__)
# --- crypto (same scheme as the app)
def ks(ek,n,L): return b''.join(hmac.new(ek,n+struct.pack('>I',j),hashlib.sha256).digest() for j in range((L+31)//32))[:L]
def enc(key,pt):
    ek,mk=key[:32],key[32:]; n=os.urandom(16); k=ks(ek,n,len(pt)); ct=bytes(a^b for a,b in zip(pt,k))
    return n+ct+hmac.new(mk,n+ct,hashlib.sha256).digest()
def dec(key,b):
    ek,mk=key[:32],key[32:]; n,ct,mac=b[:16],b[16:-32],b[-32:]
    if not hmac.compare_digest(hmac.new(mk,n+ct,hashlib.sha256).digest(),mac): raise SystemExit('STATE_MAC_BAD')
    return bytes(a^b for a,b in zip(ct,ks(ek,n,len(ct))))
def hyb(pubpem,pt):
    from cryptography.hazmat.primitives import serialization,hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    pub=serialization.load_pem_public_key(pubpem)
    k=os.urandom(64)
    w=pub.encrypt(k,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None))
    assert len(w)==256
    return w+enc(k,pt)
AR=str.maketrans('0123456789','٠١٢٣٤٥٦٧٨٩')
MON=['يناير','فبراير','مارس','أبريل','مايو','يونيو','يوليو','أغسطس','سبتمبر','أكتوبر','نوفمبر','ديسمبر']
def ardate(dt): return ('%d %s %d'%(dt.day,MON[dt.month-1],dt.year)).translate(AR)
def key(it): return '|'.join(str(it.get(x) or '') for x in ('companyId','code','name','brand'))
def c5(x): return int(x/5+0.5)*5
def status(upd,why):
    now=datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=2)))
    open(os.path.join(ROOT,'status.json'),'w').write(json.dumps({'checked':now.strftime('%Y-%m-%d %H:%M'),'feed_updatedAt':upd,'result':why}))
def main():
    cfg=json.loads(os.environ['FC_CONFIG']); sk=bytes.fromhex(cfg['state_key'])
    sp=os.path.join(ROOT,'state.enc'); st=None
    if os.path.exists(sp): st=json.loads(dec(sk,open(sp,'rb').read()))
    m=get('bukhari_meta'); upd=m.get('updatedAt'); n=m.get('productChunkCount')
    if not isinstance(upd,int) or not isinstance(n,int) or n<1 or n>20: raise SystemExit('META_BAD')
    hgot,hbad=halim_all(st)
    hfp=hashlib.sha256(json.dumps(hgot,sort_keys=True,ensure_ascii=False).encode()).hexdigest()[:16]
    if st and st.get('updatedAt')==upd and st.get('hfp')==hfp and not FORCE:
        status(upd,'nochange'); print('NO_CHANGE feed unchanged'); return
    items=[]
    for i in range(n): items+=get('bukhari_chunk_%d'%i).get('items',[])
    # --- safety checks
    prev=(st or {}).get('prices',{}); pc=(st or {}).get('count')
    tot=m.get('totalProductsCount')
    if len(items)<3000: raise SystemExit('ABORT too few items')
    if pc and abs(len(items)-pc)>pc*0.10: raise SystemExit('ABORT product count moved more than 10 percent')
    if isinstance(tot,int) and abs(tot-len(items))>len(items)*0.02: raise SystemExit('ABORT meta count mismatch')
    bad=0; notes=0; rows={}; held=[]; changed=0; pend=(st or {}).get('pend',{}); newpend={}
    seen={}
    for it in items:
        i=key(it); seen[i]=seen.get(i,0)+1
        if seen[i]>1: i=i+'#%d'%seen[i]
        p=it.get('price'); nm=it.get('name')
        if not i or not nm or not isinstance(p,(int,float)) or isinstance(p,bool) or p<=0: bad+=1; continue
        if is_note(nm): notes+=1; continue
        if i in prev:
            o=prev[i]
            if abs(p-o)>o*0.5 and abs(p-o)>50:
                if pend.get(i)==p: newpend.pop(i,None); changed+=1      # same big change seen two runs in a row: accept
                else: held.append(i); newpend[i]=p; p=o
            elif p!=o: changed+=1
        rows[i]=(it,p)
    if bad>len(items)*0.02: raise SystemExit('ABORT too many bad rows')
    if notes>20: raise SystemExit('ABORT too many heading rows')
    co=list(cfg['co']); cidx={c:j for j,c in enumerate(co)}
    out=[]; unknown_co=0
    for i,(it,p) in rows.items():
        ci=cidx.get(it.get('companyName'))
        if ci is None and it.get('companyName'):
            co.append(it['companyName']); ci=cidx[it['companyName']]=len(co)-1; unknown_co+=1
        if ci is None: continue
        br=it.get('brand') or ''
        out.append([it['name']+' — '+br,ci,p,0])
    # --- Halim house lists: one row per (oil, house), each with that house's own price
    hcount=0
    for slug,label in HALIM:
        rs=hgot.get(slug) or []
        if not rs: continue
        ci=cidx.get(label)
        if ci is None: co.append(label); ci=cidx[label]=len(co)-1
        lab=[(nm+' — '+br).strip(' —') for _c,nm,br,p in rs]
        seen=Counter(lab); done=set(); used=Counter()
        for (cd,nm,br,p),base in zip(rs,lab):
            if is_note(nm): notes+=1; continue
            L=base+' · '+cd if (seen[base]>1 and cd) else base
            if (L,p) in done: continue
            if used[L]:
                L=L+' · '+str(p)
                if (L,p) in done: continue
            done.add((L,p)); used[L]+=1
            out.append([L,ci,p,1]); hcount+=1   # 4th field: supplier list (1 = حليم جروب); the app reads it once rebuilt
    # --- oil costs linked to Bukhari rows
    links=[]; lost=[]
    for L in cfg['links']:
        r=rows.get(L['key'])
        if r is None: lost.append(L['n']); continue          # item vanished: keep app cost as is, tell the app
        links.append({'n':L['n'],'id':L['key'],'price':r[1],'inStock':bool(r[0].get('inStock',True))})
    lp={l['n']:l['price'] for l in links}
    # --- catalog selling prices (markup ratio kept from baseline)
    S=cfg['set']; cat={}; catheld=0
    for c in cfg['catalog']:
        oilc=lp.get(c['oil'])
        if oilc is None: continue
        p={}
        for z,spec in cfg['sizes'].items():
            row=[]
            for t,(zz,gc,bx,bg) in enumerate(spec):
                cost=zz*S['conc']/100*S['dens']*oilc/1000+(zz-zz*S['conc']/100)*S['alc']/1000+gc+(S['box'] if bx else 0)+(S['bag'] if bg else 0)
                new=max(c5(c['ratio'][z][t]*cost),int(-(-cost*S['fl']//5))*5)
                old=c['p0'][z][t]
                if abs(new-old)>old*0.5: new=old; catheld+=1
                row.append(str(new))
            p[z]=row
        cat[str(c['idx'])]={'n':c['n'],'p':p}
    now=datetime.datetime.fromtimestamp(upd/1000,datetime.timezone(datetime.timedelta(hours=2)))
    pub=open(os.path.join(HERE,'pub.pem'),'rb').read()
    payload={'v':1,'updated':now.strftime('%Y-%m-%d'),'ar':ardate(now),'ts':upd,'rows':out,'links':links,'co':co,
             'lost':lost,'held':len(held),'changed':changed}
    open(os.path.join(ROOT,'prices.bin'),'wb').write(hyb(pub,json.dumps(payload,ensure_ascii=False,separators=(',',':')).encode()))
    pj={'updated':now.strftime('%Y-%m-%d'),'updated_ar':ardate(now),'items':cat}
    open(os.path.join(ROOT,'catalog-prices.json'),'w',encoding='utf8').write(json.dumps(pj,ensure_ascii=False,indent=1))
    ns={'updatedAt':upd,'count':len(items),'prices':{i:p for i,(it,p) in rows.items()},'pend':newpend,'hfp':hfp,'halim':hgot}
    open(sp,'wb').write(enc(sk,json.dumps(ns).encode()))
    status(upd,'updated')
    print('OK rows=%d changed=%d held=%d bad=%d notes=%d unknown_company=%d links=%d lost=%d catalog_items=%d catalog_held=%d halim=%d halim_bad=%d co=%d'%(len(out),changed,len(held),bad,notes,unknown_co,len(links),len(lost),len(cat),catheld,hcount,len(hbad),len(co)))
if __name__=='__main__': main()
