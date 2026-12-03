"""Run only the previously affected archive positive, exact pre-delay source."""
import importlib.util,sys,unittest
from pathlib import Path
if __name__=='__main__':
    p=Path(sys.argv[1])/'test/ai01/r6-native-archive.py'
    spec=importlib.util.spec_from_file_location('archive_pre_delay',p)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    suite=unittest.TestSuite([m.ArchiveCases('test_nx_r6_archive_exact_bytes_and_sharing')])
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
