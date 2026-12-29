import csv,statistics as st,zipfile,hashlib
from pathlib import Path
rows=[]
def group(path,key,name):
    data=[r for r in csv.DictReader(open(path)) if r[key]==name]
    assert sorted(int(r['sample']) for r in data)==list(range(1,51))
    return data
def stats(label,x):
    rows.append(f"| {label} | {st.median(x):.3f} | {st.quantiles(x,n=100,method='inclusive')[94]:.3f} | {max(x):.3f} |")
for name in ['direct','miss','hit','blocked']:
    data=group('proof/dns.csv','phase',name)
    assert all(r['rcode']=='NXDOMAIN' and int(r['forwarded'])==int(name=='miss') for r in data)
    stats(name,[float(r['ms']) for r in data])
for name,limit in [('WSS',5000),('Heartbeat',60000)]:
    data=group('dashboard_records/policy.csv','channel',name)
    assert not sum(int(r['extra_callbacks']) for r in data)
    x=[float(r['applied_ms']) for r in data]
    assert max(x)<limit
    stats(name,x)
for name in ['idle','load']:
    data=group('results/resources.csv','phase',name)
    print(name,st.mean(float(r['cpu_pct_vm']) for r in data),st.mean(float(r['rss_MiB']) for r in data))
print(*rows,sep='\n')
Path('README.md').write_text("""# M4 trên abcdef ngày 29/12/2026

Đã đo bản main 80d56c2, Windows Server 2025, 2 vCPU, Python 3.12.10.
Mỗi dòng có 50 mẫu, thời gian tính bằng ms, p95 nội suy tuyến tính.
Dữ liệu gốc ở proof/dns.csv, results/resources.csv và dashboard_records/policy.csv.

| Phép đo | p50 | p95 | Max |
|---|---:|---:|---:|
"""+'\n'.join(rows)+"""

Tất cả truy vấn thử trả NXDOMAIN, chỉ cache miss chuyển tiếp đúng một lần qua Agent.
Từ POST biểu mẫu Dashboard qua HTTPS đến khi DNS Proxy cập nhật, WSS đạt 50/50 dưới 5 giây và heartbeat đạt 50/50 dưới 60 giây.
Không ghi nhận callback thừa, trước đây có 50 lần lặp ở heartbeat.
Đo WSS trên một thiết bị và heartbeat trên 10 thiết bị logic trong 5 chu kỳ 60 giây, không tính thời gian bấm trên giao diện.
Agent thử riêng chạy loopback, không đo toàn bộ bản EXE đã cài hay Tray.
CPU trung bình trên 2 vCPU và RSS lần lượt là 0,25% và 42,86 MiB khi nghỉ, 48,742% và 44,18 MiB khi tải.
Giai đoạn tải có 16.198 truy vấn, tất cả trả NXDOMAIN.
Đã đạt 11 bài pytest của test_benchmark_m4.py.
SHA-256 của m4raw.tar trên VM và máy nhận trùng nhau, 1f66bcda8d0d8684e9f6aae68cd07ad529dbcac9217caedb70745dd8aa116e40.
""",encoding='utf8')
with zipfile.ZipFile('../M4_80d56c2.zip','w',8) as z:
    for p in Path('.').rglob('*'):
        if p.is_file():z.write(p)
for p in Path('..').glob('M*.zip'):
    if 'src' in p.name:continue
    with zipfile.ZipFile(p) as z:
        assert z.testzip() is None
        print(p,len(z.namelist()),'OK')
