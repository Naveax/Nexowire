"""Read-only boundary for AI07's existing transaction. Acceptance ONLY.
No provider source edit, no runtime factory, no extra anchor lock.
The observer sees committed original tuples, not staged uncommitted rows.
"""
import contextlib,copy
from psycopg.types.json import Jsonb
def observe_pending_job(db,t):
    if not db.autocommit:raise ValueError('PENDING_LIVE_READER_AUTOCOMMIT_REQUIRED')
    result=db.execute('SELECT helper_selection.observe_pending_job_lock_review(%s::jsonb)',(Jsonb(t),)).fetchone()[0]
    if result.get('observation')!='ORIGINAL_COMMITTED_MVCC_ONLY' or result.get('effectAuthorized') is not False:
        raise ValueError('PENDING_LIVE_OBSERVATION_DENIED')
    return result

class PendingJobLiveObservation:
    def __init__(self,connect,t):
        self.t=copy.deepcopy(t);self.connect=connect
        with contextlib.closing(connect()) as db:
            db.execute("SET statement_timeout='500ms'")
            db.execute("SET lock_timeout='300ms'")
            self.original=observe_pending_job(db,self.t)
    def assert_held(self):
        # No cached permit. Every check opens a bounded independent read-only
        # observation, never a competing FOR UPDATE; equality binds identity.
        with contextlib.closing(self.connect()) as db:
            db.execute("SET statement_timeout='500ms'")
            db.execute("SET lock_timeout='300ms'")
            if observe_pending_job(db,self.t)!=self.original:
                raise ValueError('PENDING_LIVE_TRANSACTION_CHANGED')
