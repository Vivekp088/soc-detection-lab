import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from workbench import analyze, parse_events, Handler, ROOT

class AnalysisTests(unittest.TestCase):
    def test_reference(self):
        result = analyze((ROOT / "events.jsonl").read_text())
        self.assertEqual(result["counts"], {"clear":3,"review":2,"unknown":3})
        self.assertEqual(result["validation"], {"labeled":8,"matches":8,"baseline_matches":3})
    def test_unlabeled(self):
        self.assertEqual(analyze('{"id":"Z","event":1}')["validation"]["labeled"],0)
    def test_duplicate(self):
        with self.assertRaises(ValueError):
            parse_events('{"id":"X"}\n{"id":"X"}')
    def test_invalid_records(self):
        for raw in ('', '[]', '{"id":"X","event":true}', '{"id":"X","argument_kind":[]}',
                    '{"id":"X","command":"unexpected"}','{"id":"X","expected":[]}',
                    '{"id":"X","image":"folder/tool.exe"}', 'not json'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                parse_events(raw)
    def test_limit(self):
        with self.assertRaises(ValueError):
            parse_events("\n".join(json.dumps({"id":str(i)}) for i in range(1001)))

class HTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"
    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()
    def test_page_and_sample(self):
        with urlopen(self.url + "/") as response:
            self.assertIn(b"<title>SOC Workbench | Vivek Patel</title>", response.read())
            self.assertIn("frame-ancestors",response.headers["Content-Security-Policy"])
        with urlopen(self.url + "/api/sample") as response:
            self.assertEqual(len(json.load(response)["cases"]),8)
    def test_import(self):
        request = Request(self.url + "/api/analyze",data=json.dumps({"jsonl":'{"id":"Z","event":1}'}).encode(),
                          headers={"Content-Type":"application/json"})
        with urlopen(request) as response:
            self.assertEqual(json.load(response)["counts"]["unknown"],1)
    def test_rejections(self):
        for path, headers, data, status in [
            ("/missing",{},None,404),
            ("/",{"Host":"example.invalid"},None,403),
            ("/api/analyze",{"Content-Type":"text/plain"},b"test",415),
            ("/api/analyze",{"Content-Type":"application/json","Origin":"http://example.invalid"},b"{}",403),
            ("/api/analyze",{"Content-Type":"application/json"},b"{}",400)]:
            with self.subTest(path=path,status=status), self.assertRaises(HTTPError) as error:
                urlopen(Request(self.url+path,headers=headers,data=data))
            self.assertEqual(error.exception.code,status)
