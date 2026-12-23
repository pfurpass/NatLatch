"""Verify a PAM login using the local PVE ticket API. Never persist tickets."""
from http.client import HTTPSConnection, HTTPException
import json
import re
import ssl
from urllib.parse import urlencode

USER = 'root@pam'
CA = '/etc/pve/pve-root-ca.pem'


def ticket(fields):
    conn = HTTPSConnection('127.0.0.1', 8006, timeout=7,
                           context=ssl.create_default_context(cafile=CA))
    try:
        conn.request('POST', '/api2/json/access/ticket',
                     urlencode({'username': USER, **fields}),
                     {'Content-Type': 'application/x-www-form-urlencoded'})
        response = conn.getresponse()
        if response.status in (400, 401, 403):
            return {}
        if response.status != 200:
            raise HTTPException('PVE unavailable')
        data = json.loads(response.read(262144)).get('data')
        return data if isinstance(data, dict) and data.get('username') == USER else {}
    finally:
        conn.close()


def login(form):
    pw = form.get('password','')
    code = form.get('otp','').strip()
    if form.get('username') not in ('root',USER) or not pw or pw.startswith('PVE:'):
        return False
    data = ticket({'password': pw})
    if data.get('NeedTFA'):
        if not re.fullmatch('[0-9]{6}',code) or not data.get('ticket'):
            return False
        data = ticket({'tfa-challenge':data['ticket'], 'password':'totp:'+code})
    return (data.get('username') == USER and not data.get('NeedTFA')
            and str(data.get('ticket','')).startswith('PVE:root@pam:'))
