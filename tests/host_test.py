import contextlib
import hashlib
import http.client
import importlib.util
import json
import os
import secrets
import tempfile
import threading
import unittest
from pathlib import Path

path=Path(__file__).resolve().parents[1]/"server"/"app.py"
spec=importlib.util.spec_from_file_location("host",str(path));host=importlib.util.module_from_spec(spec);spec.loader.exec_module(host)
SAMPLE="proxies: []\nproxy-groups: []\nrules: [MATCH,DIRECT]\n"
class TestHost(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.server=host.BoundedServer(("127.0.0.1",0),host.Handler,host.Store(Path(self.tmp.name)/"db.sqlite"),secrets.token_urlsafe(32),"https://own.example.invalid/private-subs")
        self.admin=self.server.admin.decode();self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join(timeout=2);self.tmp.cleanup()
    def req(self,method,path,auth=False,obj=None,headers=None):
        hdr=dict(headers or {})
        if auth:hdr["Authorization"]="Bearer "+self.admin
        body=None
        if obj is not None:body=json.dumps(obj).encode();hdr["Content-Type"]="application/json"
        conn=http.client.HTTPConnection("127.0.0.1",self.server.server_port,timeout=3)
        try:
            conn.request(method,path,body=body,headers=hdr);r=conn.getresponse();return r.status,r.read(),dict(r.getheaders())
        finally:conn.close()
    def create(self):
        status,b,h=self.req("POST","/api/profiles",True,{"name":"示例","yaml":SAMPLE})
        self.assertEqual(status,201);r=json.loads(b);return r["id"],r["url"].split("/private-subs",1)[1]
    def test_security_and_lifecycle(self):
        self.assertEqual(self.req("GET","/healthz")[0],200)
        self.assertEqual(self.req("GET","/api/profiles")[0],401)
        self.assertEqual(self.req("POST","/api/profiles",False,{"name":"x","yaml":SAMPLE})[0],401)
        self.assertEqual(self.req("POST","/api/profiles",True,{"name":"x","yaml":SAMPLE},{"Origin":"https://wrong.example.invalid"})[0],403)
        ident,link=self.create()
        status,b,h=self.req("GET",link);self.assertEqual(status,200);self.assertEqual(b.decode(),SAMPLE);self.assertIn("no-store",h["Cache-Control"]);self.assertEqual(h["Referrer-Policy"],"no-referrer")
        listing=self.req("GET","/api/profiles",True)[1];self.assertIn(ident.encode(),listing);self.assertNotIn(link.encode(),listing)
        newer=SAMPLE+"# hot update\n";self.assertEqual(self.req("PUT","/api/profiles/"+ident,True,{"name":"新版","yaml":newer})[0],200)
        self.assertEqual(self.req("GET",link)[1].decode(),newer)
        r=self.req("POST","/api/profiles/"+ident+"/rotate",True);self.assertEqual(r[0],200)
        new=json.loads(r[1])["url"].split("/private-subs",1)[1]
        self.assertEqual(self.req("GET",link)[0],404);self.assertEqual(self.req("GET",new)[1].decode(),newer)
        raw_token=new.rsplit("/",1)[1].split(".yaml")[0]
        self.assertNotIn(raw_token.encode(),Path(self.server.store.path).read_bytes())
        self.assertEqual(self.req("DELETE","/api/profiles/"+ident,True)[0],200);self.assertEqual(self.req("GET",new)[0],404)
        self.assertEqual(self.req("GET","/fetch?url=https://example.invalid")[0],404)
        self.assertEqual(self.req("GET","/convert/assets/../../app.py")[0],404)
        self.assertEqual(self.req("POST","/api/profiles",True,{"name":"x","yaml":"a"*(host.MAX_CONFIG+1)})[0],413)
        self.assertEqual(self.req("POST","/api/profiles",True,{"name":"x","yaml":""})[0],400)
    def test_loopback(self):
        with self.assertRaises(ValueError):host.BoundedServer(("0.0.0.0",0),host.Handler,self.server.store,self.admin,"https://own.example.invalid")
if __name__=="__main__":unittest.main(verbosity=2)
