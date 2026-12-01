import base64
import hashlib
import importlib
import json
import os
import sqlite3
import tempfile

import pytest
from fastapi.testclient import TestClient

TEMP = tempfile.TemporaryDirectory(prefix='imageguard-tests-')
os.environ['IMAGEGUARD_DATA'] = TEMP.name
lab = importlib.import_module('backend.app')

@pytest.fixture(scope='module')
def client():
    with TestClient(lab.app) as client:
        response=client.post('/api/setup',json={'username':'labadmin','password':'test-laboratory-2984'})
        assert response.status_code==200, response.text
        yield client

@pytest.fixture(scope='module')
def reference(client):
    data=lab.worker('seed')[0]
    response=client.post('/api/images',json={'filename':'trusted-landscape.png','data':data})
    assert response.status_code==200,response.text
    return response.json(),data

def test_authentication_and_single_setup(client):
    assert client.post('/api/setup',json={'username':'other','password':'long-test-password'}).status_code==409
    with TestClient(lab.app) as outsider:
        assert outsider.get('/api/images').status_code==401
        assert outsider.post('/api/login',json={'username':'labadmin','password':'incorrect'}).status_code==401
        assert outsider.post('/api/login',json={'username':'labadmin','password':'test-laboratory-2984'}).status_code==200

def test_sample_library_contains_real_evidence(client):
    response=client.post('/api/seed',json={})
    assert response.status_code==200,response.text
    overview=client.get('/api/overview').json()
    assert overview['registered']==4 and overview['attacks']==2
    assert overview['authentic']==2 and overview['tampered']==2
    assert overview['verifications']==4
    assert len(client.get('/api/reports').json())==4
    assert client.post('/api/seed',json={}).status_code==409

def test_reference_signature_and_exact_hash(client,reference):
    image,data=reference
    assert image['sha256']==hashlib.sha256(base64.b64decode(data)).hexdigest()
    assert lab.signature_ok(lab.image_row(image['id']))
    r=client.post('/api/verify',json={'image_id':image['id'],'use_original':True}).json()
    assert r['result']=='Authentic'
    assert r['signature_valid'] and r['original_storage_valid'] and r['hash_matches']
    assert r['comparison']['changed_pixels']==0

@pytest.mark.parametrize('kind,params,result,pixels',[('pixel',{'x':20,'y':30,'size':5,'color':'#ff0000'},'Tampered',25),('metadata',{'Author':'Someone else'},'Tampered',0),('compression',{'quality':15},'Tampered',None),('conversion',{'format':'JPEG'},'Tampered',None),('corruption',{'bytes':16},'Invalid image',None),('reference',{},'Untrusted reference',None)])
def test_attack_detected_and_original_preserved(client,reference,kind,params,result,pixels):
    image,data=reference; row_before=lab.image_row(image['id'])
    a=client.post('/api/attacks',json={'image_id':image['id'],'kind':kind,'params':params})
    assert a.status_code==200,a.text
    r=client.post('/api/verify',json={'image_id':image['id'],'attack_id':a.json()['id']})
    assert r.status_code==200,r.text
    r=r.json(); assert r['result']==result
    if pixels is not None: assert r['comparison']['changed_pixels']==pixels
    if kind=='metadata': assert any(d['field']=='Author' for d in r['metadata_differences'])
    if kind=='reference': assert r['signature_valid'] is False and r['reference_simulation']
    if kind=='corruption': assert r['submitted_sha256'] and 'validation_error' in r
    row_after=lab.image_row(image['id'])
    assert row_before['manifest']==row_after['manifest'] and row_before['signature']==row_after['signature']
    assert (lab.DATA/row_after['path']).read_bytes()==base64.b64decode(data)

def test_replacement_and_external_upload(client,reference):
    image,_=reference; replacement=lab.worker('seed')[1]
    a=client.post('/api/attacks',json={'image_id':image['id'],'kind':'replacement','params':{},'replacement':replacement})
    assert a.status_code==200,a.text
    r=client.post('/api/verify',json={'image_id':image['id'],'data':replacement}).json()
    assert r['result']=='Tampered' and r['comparison']['changed_pixels']>0

def test_unknown_invalid_and_empty_files(client,reference):
    _,data=reference
    r=client.post('/api/verify',json={'image_id':'IMG-UNKNOWN','data':data}).json()
    assert r['result']=='Unknown image'
    raw=b'not an image'
    r=client.post('/api/verify',json={'image_id':'IMG-UNKNOWN','data':base64.b64encode(raw).decode()}).json()
    assert r['result']=='Invalid image' and r['submitted_sha256']==hashlib.sha256(raw).hexdigest()
    assert client.post('/api/images',json={'filename':'empty.png','data':''}).status_code==400
    assert client.post('/api/images',json={'filename':'bad.png','data':'!not-base64'}).status_code==400

def test_roles_and_csrf(client,reference):
    image,data=reference
    assert client.post('/api/users',json={'username':'attacker','password':'attacker-password-1','role':'attacker'}).status_code==200
    with TestClient(lab.app) as attacker:
        assert attacker.post('/api/login',json={'username':'attacker','password':'attacker-password-1'}).status_code==200
        assert attacker.post('/api/images',json={'filename':'test.png','data':data}).status_code==403
        assert attacker.post('/api/verify',json={'image_id':image['id'],'use_original':True}).status_code==403
        assert attacker.get('/api/reports').status_code==403
        assert attacker.get('/api/audit').status_code==403
        assert attacker.post('/api/users',json={}).status_code==403
        assert attacker.post('/api/attacks',json={'image_id':image['id'],'kind':'pixel','params':{}}).status_code==200
    assert client.post('/api/attacks',json={},headers={'Origin':'https://untrusted.example'}).status_code==403

def test_stored_reference_and_original_tampering(client,reference):
    image,_=reference; original=lab.image_row(image['id']); changed=json.loads(original['manifest']); changed['sha256']='1'*64
    with lab.conn() as db: db.execute('UPDATE images SET manifest=? WHERE id=?',(json.dumps(changed),image['id']))
    r=client.post('/api/verify',json={'image_id':image['id'],'use_original':True}).json()
    assert r['result']=='Untrusted reference'
    assert client.get(f"/api/images/{image['id']}/file").status_code==409
    with lab.conn() as db: db.execute('UPDATE images SET manifest=? WHERE id=?',(original['manifest'],image['id']))
    path=lab.DATA/original['path']; previous=path.read_bytes(); path.write_bytes(previous+b'altered storage')
    try:
        r=client.post('/api/verify',json={'image_id':image['id'],'use_original':True}).json()
        assert r['result']=='Untrusted reference' and not r['original_storage_valid']
    finally: path.write_bytes(previous)

def test_reports_audit_and_security_headers(client,reference):
    image,_=reference
    r=client.post('/api/verify',json={'image_id':image['id'],'use_original':True}).json()
    download=client.get(f"/api/reports/{r['id']}/download")
    assert download.status_code==200 and download.json()['id']==r['id']
    assert 'attachment' in download.headers['content-disposition']
    assert client.get('/api/audit').json()[0]['action']=='Image verified'
    overview=client.get('/api/overview')
    assert overview.json()['verifications']>=10
    assert overview.headers['X-Content-Type-Options']=='nosniff'
    assert overview.headers['Cache-Control']=='no-store'
    assert client.get('/').status_code==200
