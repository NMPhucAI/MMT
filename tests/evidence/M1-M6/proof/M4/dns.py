import os,sys,tempfile,threading,socketserver,ssl,http.client,http.server,subprocess,time,platform,csv
from pathlib import Path
from dataclasses import replace
from dnslib import DNSRecord,RR,A,RCODE
from agent.net_sync.mock_server_stub import generate_self_signed_cert
from agent.net_sync.demo_dns_f2 import load_default_policy_6_11,DEFAULT_CATALOG_PATH,query_dns
from agent.os_tray.win_service import OgkAgentOrchestrator
from agent.shared.config import AgentConfig
output=Path("proof")
output.mkdir(exist_ok=True)
host="127.0.0.1"
blocked="deny.lab.test"
def answer(b):
    q=DNSRecord.parse(b)
    assert str(q.q.qname)==blocked+"."
    r=q.reply()
    r.add_answer(RR(q.q.qname,rdata=A(host),ttl=60))
    return bytes(r.pack())
class Resolver(socketserver.BaseRequestHandler):
    def handle(self):
        b,s=self.request
        s.sendto(answer(b),self.client_address)
class TLSResolver(socketserver.StreamRequestHandler):
    def handle(self):
        result=answer(self.rfile.read(int.from_bytes(self.rfile.read(2),"big")))
        self.wfile.write(len(result).to_bytes(2,"big")+result)
class LabHTTP(http.server.BaseHTTPRequestHandler):
    def log_message(self,*a):pass
    def reply(self,b,m):
        self.send_response(200)
        self.send_header("Content-Type",m)
        self.send_header("Content-Length",str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def do_POST(self):
        assert self.path=="/dns-query"
        self.reply(answer(self.rfile.read(int(self.headers["Content-Length"]))),"application/dns-message")
    def do_GET(self):
        if self.path=="http://deny.lab.test/demo":
            relay=http.client.HTTPConnection(host,web,timeout=4)
            relay.request("GET","/demo")
            self.reply(relay.getresponse().read(),"text/plain")
        elif self.path=="/demo": self.reply(b"LAB_OK","text/plain")
        else:self.send_error(404)
def serve(cls,handler,ctx=None):
    s=cls((host,0),handler)
    if ctx:s.socket=ctx.wrap_socket(s.socket,server_side=True)
    threading.Thread(target=s.serve_forever,daemon=True).start()
    return s.server_address[1]
def worker():
    with tempfile.TemporaryDirectory() as tmp:
        cfg=AgentConfig(True,host,0,"168.63.129.16",host,0,Path(tmp),"https://127.0.0.1:8443",7)
        policy=replace(load_default_policy_6_11(DEFAULT_CATALOG_PATH),domain_rules=[dict(domain=blocked,allowed=False)])
        a=OgkAgentOrchestrator(config=cfg,policy=policy,enable_dns=True,dry_run_app_kill=True,tray_startup_grace_sec=300)
        p=a.dns_proxy
        old=p._forward
        def count(q):
            print("FWD",flush=True)
            return old(q)
        # count upstream requests in memory, without logging query names
        counts=[0]
        def measured(q):
            counts[0]+=1
            return old(q)
        p._forward=measured
        a.start(run_background_loop=True)
        print(p.address[1],flush=True)
        for line in sys.stdin:
            if line.strip()=="done":break
            print(counts[0],flush=True)
        a.stop()
if __name__=="__main__" and "worker" in sys.argv:
    worker()
    sys.exit()
print(platform.platform(),platform.python_version(),os.cpu_count())
child=subprocess.Popen([sys.executable,"-B",__file__,"worker"],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
def readcount():
    child.stdin.write("count\n")
    child.stdin.flush()
    return int(child.stdout.readline())
def get(p,path):
    h=http.client.HTTPConnection(host,p,timeout=4)
    h.request("GET",path)
    return h.getresponse().read().decode()
port=int(child.stdout.readline())
def control():
    return RCODE[query_dns(blocked,host=host,port=port).header.rcode]
try:
    if "smoke" not in sys.argv:
        with open(output/"dns.csv","w",newline="") as stream:
            w=csv.writer(stream)
            w.writerow(["sample","phase","ms","rcode","forwarded"])
            for i in range(50):
                for phase,server,p,name in [("direct","168.63.129.16",53,"d"),("miss",host,port,"p"),("hit",host,port,"p"),("blocked",host,port,"b")]:
                    domain=blocked if name=="b" else f"{name}{i}-{os.getpid()}.example"
                    before=readcount()
                    start=time.perf_counter()
                    r=query_dns(domain,host=server,port=p)
                    elapsed=(time.perf_counter()-start)*1000
                    w.writerow([i+1,phase,elapsed,RCODE[r.header.rcode],readcount()-before])
finally:
    child.communicate("done\n",timeout=10)
