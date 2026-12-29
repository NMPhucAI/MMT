import sys,tempfile
from pathlib import Path
from unittest.mock import patch
root=Path.cwd()
sys.path.insert(0,str(root/'tests/integration'))
from test_tv1_tv3_integration import TestTv1Tv3Integration as IT
from agent.os_tray.win_service import OgkAgentOrchestrator
from agent.shared.config import AgentConfig
t=IT()
IT.setUpClass()
try:
    child,code=t._create_child_and_enroll_code("LabClock")
    store=t._new_local_store()
    sync=t._new_sync_client(store)
    enrolled=sync.enroll(code,raw_fingerprint="lab-m6-check")
    old=sync.fetch_and_apply_policy().policy
    with tempfile.TemporaryDirectory() as tmp:
        cfg=AgentConfig(True,"127.0.0.1",0,"1.1.1.1","127.0.0.1",0,Path(tmp),t._base_url,7)
        orch=OgkAgentOrchestrator(config=cfg,device_id=enrolled.credentials.device_id,local_store=store,sync_client=sync,policy=old,dry_run_app_kill=True)
        from datetime import datetime, timedelta
        from time import sleep
        from agent.os_tray.time_enforcer import ActivitySnapshot
        te=orch.time_enforcer
        real=te._clock.wall_utc
        readings=[]
        def observe(iso):
            result=original(iso)
            readings.append((iso,result))
            return result
        original=te.sync_server_time
        with patch.object(te,'sync_server_time',observe), patch.object(te._probe,'sample',return_value=ActivitySnapshot(False,0)):
            te.tick()
            start=prev=te.get_status().remaining_seconds
            for i,hours in enumerate([0,-3,0]):
                sleep(2)
                with patch.object(te._clock,'wall_utc',lambda: real()+timedelta(hours=hours)):
                    cycle=sync.sync_once(used_sec_today=0)
                    assert cycle.error is None, cycle.error
                    print('events',cycle.events)
                    hb=cycle.heartbeat
                    assert hb and hb.server_utc_iso==store.get_sync_state('last_heartbeat_utc')
                    assert len(readings)==i+1
                    iso,res=readings[-1]
                    delta=(te.trusted_utc_now()-datetime.fromisoformat(iso)).total_seconds()
                    status=te.tick()
                    now=status.remaining_seconds
                    print(i+1,iso,'wall_offset_hours',hours,'drift',res.drift_seconds,'tamper',res.tampered,'anchor_delta',delta,'remaining',prev,'->',now)
                    assert iso==hb.server_utc_iso and abs(delta)<3
                    assert res.tampered==bool(hours) and abs(res.drift_seconds-hours*3600)<5
                    assert now<=prev
                    prev=now
            assert prev<start
            print('PASS 3/3 UTC updates, simulated rollback detected, quota decreased, recovery verified')
finally:
    t.doCleanups()
    IT.tearDownClass()

