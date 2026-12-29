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
    sync.enroll(code,raw_fingerprint="lab-m6-check")
    old=sync.fetch_and_apply_policy().policy
    with tempfile.TemporaryDirectory() as tmp:
        cfg=AgentConfig(True,"127.0.0.1",0,"1.1.1.1","127.0.0.1",0,Path(tmp),t._base_url,7)
        orch=OgkAgentOrchestrator(config=cfg,local_store=store,sync_client=sync,policy=old,dry_run_app_kill=True)
        with patch.object(orch.time_enforcer,"sync_server_time",wraps=orch.time_enforcer.sync_server_time) as cb:
            for i in range(2):
                hb=sync.sync_once(used_sec_today=0).heartbeat
                assert hb and hb.server_utc_iso==store.get_sync_state('last_heartbeat_utc')
                print('Heartbeat',i+1,hb.server_utc_iso,'SQLite drift',store.get_sync_state('last_clock_drift_sec'),'sync_server_time calls',cb.call_count)
            print('Clock forwarded to TimeEnforcer:',cb.call_count==2)
finally:
    t.doCleanups()
    IT.tearDownClass()
