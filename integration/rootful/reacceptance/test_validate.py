"""Pure negative controls for the result parser; no VM, privilege or network."""
import importlib.util, json, pathlib, subprocess, sys, tempfile, unittest
sys.dont_write_bytecode=True
TOOLKIT=pathlib.Path(__file__).resolve().parent
_spec=importlib.util.spec_from_file_location('mydocker_test_validator',TOOLKIT/'validate.py')
_validator=importlib.util.module_from_spec(_spec); _spec.loader.exec_module(_validator)
check_go_stream=_validator.check_go_stream

class GoStreamTests(unittest.TestCase):
    def setUp(self):
        self.events=[{'Action':'start','Package':'mydocker/cmd/mydockerd'},{'Action':'run','Package':'mydocker/cmd/mydockerd','Test':'TestRootfulM5Example'},{'Action':'pass','Package':'mydocker/cmd/mydockerd','Test':'TestRootfulM5Example'},{'Action':'pass','Package':'mydocker/cmd/mydockerd'}]
    def encode(self,events):
        return b''.join(json.dumps(x).encode()+b'\n' for x in events)
    def check(self,raw):
        return check_go_stream(raw,'mydocker/cmd/mydockerd','TestRootfulM5Example')
    def test_complete(self):
        self.assertEqual(self.check(self.encode(self.events))['tests_including_subtests'],1)
    def test_rejections(self):
        bad=[b'', self.encode(self.events)[:-1],self.encode(self.events[:1]+self.events[-1:]),self.encode(self.events[:-1]),self.encode(self.events+self.events[-1:])]
        for action in ('skip','fail'):
            events=[dict(x) for x in self.events]; events[2]['Action']=action; bad.append(self.encode(events))
        for field,value in [('Package','wrong'),('Test','TestOther')]:
            events=[dict(x) for x in self.events]; events[1][field]=value; bad.append(self.encode(events))
        for value in bad:
            with self.subTest(raw=value),self.assertRaises((ValueError,json.JSONDecodeError)):
                self.check(value)

    def test_isolated_harness_uses_exact_validator(self):
        """Isolated Python loads the sibling validator and ignores an untrusted cwd module."""
        script='''import importlib.util,sys
spec=importlib.util.spec_from_file_location('checked_harness',sys.argv[1])
harness=importlib.util.module_from_spec(spec);spec.loader.exec_module(harness)
result=harness.validator.check_go_stream(sys.stdin.buffer.read(),'mydocker/cmd/mydockerd','TestRootfulM5Example')
assert result['tests_including_subtests']==1
'''
        with tempfile.TemporaryDirectory() as directory:
            pathlib.Path(directory,'validate.py').write_text('raise RuntimeError("foreign validator loaded")\n')
            command=[sys.executable,'-B','-I','-c',script,str(TOOLKIT/'harness.py')]
            good=subprocess.run(command,input=self.encode(self.events),capture_output=True,cwd=directory,timeout=10)
            self.assertEqual(good.returncode,0,good.stderr.decode())
            bad=subprocess.run(command,input=b'',capture_output=True,cwd=directory,timeout=10)
            self.assertNotEqual(bad.returncode,0)
            self.assertIn(b'empty or incomplete Go JSON stream',bad.stderr)
            self.assertNotIn(b'foreign validator loaded',bad.stderr)
if __name__=='__main__': unittest.main()
