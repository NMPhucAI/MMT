import os,sys,time,statistics,csv,subprocess,threading,json
from pathlib import Path
import psutil
from agent.net_sync.demo_dns_f2 import DnsProxy,load_catalog,load_default_policy_6_11,DEFAULT_CATALOG_PATH,query_dns
from dnslib import RCODE
out=Path("results")
out.mkdir(exist_ok=True)

from agent.os_tray.win_service import OgkAgentOrchestrator
from agent.shared.config import AgentConfig
import tempfile
if "worker" in sys.argv:
    with tempfile.TemporaryDirectory() as tmp:
        cfg=AgentConfig(True,"127.0.0.1",0,"168.63.129.16","127.0.0.1",0,Path(tmp),"https://127.0.0.1:8443",7)
        a=OgkAgentOrchestrator(config=cfg,policy=load_default_policy_6_11(DEFAULT_CATALOG_PATH),enable_dns=True,dry_run_app_kill=True,tray_startup_grace_sec=300)
        a.start(run_background_loop=True)
        try:
            print(os.getpid(),a.dns_proxy.address[1],flush=True)
            input()
        finally:a.stop()
    sys.exit()
if __name__=="__main__":
    def query(name):
        return query_dns(name,host="127.0.0.1",port=port)
    child=subprocess.Popen([sys.executable,"-B",__file__,"worker"],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
    try:
        worker_pid,port=map(int,child.stdout.readline().split())
        for name in ["facebook.com","use-application-dns.net","dns.google","cloudflare-dns.com"]:
            print(name,RCODE[query(name).header.rcode],flush=True)
        proc=psutil.Process(worker_pid)
        print("Worker PID",worker_pid,"Launcher PID",child.pid,"vCPU",os.cpu_count(),flush=True)
        stop=threading.Event()
        hits=[]
        def burst():
            while not stop.is_set():
                a=query("facebook.com")
                hits.append(a.header.rcode)
        with open(out/"resources.csv","w",newline="") as f:
            w=csv.writer(f)
            w.writerow(["phase","sample","elapsed_sec","cpu_pct_one_core","cpu_pct_vm","rss_MiB","completed_queries"])
            for phase in ["idle","load"]:
                if phase=="load":
                    t=threading.Thread(target=burst,daemon=True)
                    t.start()
                rows=[]
                proc.cpu_percent()
                last=time.monotonic()
                prev=0
                for i in range(50):
                    cpu=proc.cpu_percent(interval=.25)
                    now=time.monotonic()
                    rss=proc.memory_info().rss/1048576
                    count=len(hits)
                    w.writerow([phase,i+1,now-last,cpu,cpu/os.cpu_count(),rss,count-prev])
                    rows.append([cpu/os.cpu_count(),rss])
                    prev=count
                    last=now
                print(phase,"CPU% VM, RSS MiB",list(map(statistics.mean,zip(*rows))),flush=True)
            stop.set()
            t.join(5)
            print("queries",len(hits),"NXDOMAIN",hits.count(RCODE.NXDOMAIN))
    finally:
        child.communicate("\n",timeout=10)

