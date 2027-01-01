#!/usr/bin/env python3
"""Several Grace processes and the SQLite library write to one database file.

usage: sqlite_stress.py [seed] [rounds]     GRACE=<compiler>

Each round runs single writers, writers side by side, writers next to SQLite itself, and
writers that are killed at a random moment. SQLite then checks the file and every row.
"""
import os, random, shutil, sqlite3, subprocess, sys, tempfile, threading, time

seed = int(sys.argv[1]) if len(sys.argv) > 1 else 1
rounds = int(sys.argv[2]) if len(sys.argv) > 2 else 3
here = os.path.dirname(os.path.abspath(__file__))
d = tempfile.mkdtemp(prefix="grace-sqlite-stress-")
b = os.path.join(d, "writer.exe" if os.name == "nt" else "writer")
subprocess.run([os.environ.get("GRACE", "grace"), "build", os.path.join(here, "sqlite_stress.grace"), "--release", "-o", b], check=True)
bad = 0
R = str(seed)

def body(i,v,n):
    u=f"<{i}:{v}>"; return (u*(n//len(u)+1))[:n]
def check(p):
    try: return check2(p)
    except sqlite3.DatabaseError as e: return [str(e)],[],None
def check2(p):
    c=sqlite3.connect(p,timeout=20); r=c.execute("pragma integrity_check").fetchall()
    w=[i for i,v,n,t in c.execute("select id,ver,n,body from t") if t!=body(i,v,n)]; n=c.execute("select count(*),sum(n) from t").fetchone(); c.close(); return r,w[:5],n
def peer(p,me,stop,out):
    c=sqlite3.connect(p,timeout=20,isolation_level=None); rnd=random.Random(int(R)*10+me); k=1; n=0
    while not stop.is_set():
        try:
            if k==1: k=(c.execute("select coalesce(max(id),0) from t where id%8=?",(me,)).fetchone()[0])//8+1
            i=k*8+me; m=rnd.choice([50,2000,9000,40000]); x=rnd.random()
            if x<.5: c.execute("insert into t values(?,?,?,?,?)",(i,0,m,"p",body(i,0,m))); k+=1
            elif x<.6: c.execute("delete from t where id=?",(rnd.randrange(1,k+1)*8+me,))
            else:
                for i,v,m,t in c.execute("select id,ver,n,body from t order by random() limit 20").fetchall():
                    if t!=body(i,v,m): out.append(("peer mismatch",i))
            if rnd.random()<.4: c.close(); c=sqlite3.connect(p,timeout=20,isolation_level=None)
            n+=1
        except sqlite3.OperationalError as e:
            if "locked" not in str(e) and "no such table" not in str(e): out.append(str(e))
        time.sleep(.002)
    c.close(); out.append(f"peer {n} ops")
def go(name,argss,peers):
    global bad
    p=os.path.join(d,name+".db"); stop=threading.Event(); out=[]
    ps=[subprocess.Popen([b,p]+a,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True) for a in argss]
    time.sleep(.2 if peers else 0); ts=[threading.Thread(target=peer,args=(p,7-i,stop,out)) for i in range(peers)]; [t.start() for t in ts]
    o=[]
    for q in ps:
        try: o.append(q.communicate(timeout=90)[0].strip()[-200:])
        except subprocess.TimeoutExpired: q.kill(); o.append("TIMEOUT")
    stop.set(); [t.join() for t in ts]; r,w,n=check(p)
    ok=r==[("ok",)] and not w and all(x.startswith("ok") for x in o) and all("ops" in x for x in out)
    if not ok: bad+=1
    print("PASS" if ok else "FAIL",name,n,o,out[:4],"" if r==[("ok",)] else r[:3],w)
def kill(name):
    global bad
    rnd=random.Random(R+name); mode=rnd.choice(["WAL","WAL","DELETE"]); p=os.path.join(d,name+".db")
    for again in range(3):
        ps=[subprocess.Popen([b,p,str(i),"100000","many",str(again),mode,"40"],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True) for i in range(1,rnd.choice([2,4]))]
        time.sleep(rnd.uniform(.05,.5)); [q.kill() for q in ps]; o=[q.communicate()[0] for q in ps]
        if any("FAIL" in x for x in o): bad+=1; print("FAIL",name,mode,o)
    i,w,n=check(p)
    if i!=[("ok",)] or w: bad+=1; print("FAIL",name,mode,i,w)
    else: print("PASS",name,mode,n)
for R in map(str,range(seed,seed+rounds)):
    go("solo"+R,[["1","700","solo",R]],0)
    go("solo-delete"+R,[["1","300","solo",R,"DELETE"]],0)
    go("solo-checkpoint"+R,[["1","700","solo",R,"WAL","40"]],0)
    go("three"+R,[[str(i),"250","many",R,"WAL","60"] for i in (1,2,3)],0)
    go("with-sqlite"+R,[[str(i),"250","many",R,"WAL","60"] for i in (1,2)],1)
    for k in range(3): go(f"peer{R}-{k}",[[str(i),"120","many",R+str(k),"WAL","60"] for i in (1,2)],1)
    for k in range(4): kill(f"kill{R}-{k}")
shutil.rmtree(d,ignore_errors=True)
print("failed" if bad else "all passed",bad)
sys.exit(1 if bad else 0)
