#!/usr/bin/env python3
import json, os, hmac, hashlib, base64, urllib.parse, uuid, requests, traceback
from datetime import datetime, timezone
from http.server import HTTPServer, BaseHTTPRequestHandler

AK_ID = os.environ.get("SMS_AK_ID", "")
AK_SECRET = os.environ.get("SMS_AK_SECRET", "")
SMS_API = "https://dysmsapi.aliyuncs.com/"
REGION = "cn-hangzhou"

def log(msg):
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)

def decode_double_utf8(raw):
    """解码老SDK的双重UTF-8编码"""
    try:
        d = urllib.parse.unquote(raw)
        return d.encode('latin-1').decode('utf-8')
    except:
        return raw

def sign_aliyun(params, secret):
    sp = sorted(params.items(), key=lambda x: x[0])
    cq = "&".join([f"{k}={urllib.parse.quote(str(v), safe='-_.~')}" for k,v in sp])
    ss = f"GET&{urllib.parse.quote_plus('/')}&{urllib.parse.quote_plus(cq, safe='')}"
    return base64.b64encode(hmac.new((secret+"&").encode(), ss.encode(), hashlib.sha1).digest()).decode()

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            # Query string params (method, sign, etc.)
            qs = {}
            if '?' in self.path:
                qs = dict(urllib.parse.parse_qsl(self.path.split('?',1)[1]))
            
            # POST body params (phone, template, params)
            cl = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(cl).decode('utf-8', errors='replace')
            post = {}
            for pair in body.split('&'):
                if '=' in pair:
                    k, v = pair.split('=', 1)
                    post[urllib.parse.unquote(k)] = urllib.parse.unquote(v)
            
            params = {**qs, **post}
            method = params.get('method', '')
            
            if 'sms.num.send' in method:
                result = self.do_send(params)
            else:
                result = {'error_response': {'code':29,'msg':'Invalid','sub_code':'','sub_msg':method}}
            
            resp = json.dumps(result, ensure_ascii=False).encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'application/json;charset=utf-8')
            self.send_header('Content-Length', len(resp))
            self.end_headers()
            self.wfile.write(resp)
        except Exception as e:
            log(f"ERR: {traceback.format_exc()}")
            self.send_response(500)
            self.end_headers()

    def do_send(self, p):
        phone = p.get('rec_num', '')
        tpl = p.get('sms_template_code', '')
        sign = decode_double_utf8(p.get('sms_free_sign_name', ''))
        
        # 只提取 code（验证码），过滤 product 等乱码参数
        raw_param = p.get('sms_param', '{}')
        try:
            raw_data = json.loads(raw_param)
        except:
            raw_data = {}
        code = raw_data.get('code', '') if isinstance(raw_data, dict) else str(raw_data)
        if not code:
            # 尝试从 object values 找
            if isinstance(raw_data, dict) and raw_data:
                code = str(list(raw_data.values())[0])
        tparam = {"code": code}
        
        log(f"SEND to={phone} tpl={tpl} sign={sign} code={code}")
        
        ts = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        ap = {
            'AccessKeyId': AK_ID, 'Action': 'SendSms', 'Format': 'JSON',
            'PhoneNumbers': phone, 'RegionId': REGION,
            'SignName': sign, 'SignatureMethod': 'HMAC-SHA1',
            'SignatureNonce': str(uuid.uuid4()), 'SignatureVersion': '1.0',
            'TemplateCode': tpl,
            'TemplateParam': json.dumps(tparam, ensure_ascii=False),
            'Timestamp': ts, 'Version': '2017-05-25',
        }
        ap['Signature'] = sign_aliyun(ap, AK_SECRET)
        
        try:
            r = requests.get(SMS_API, params=ap, timeout=10)
            log(f"ALI: {r.status_code} {r.text[:400]}")
            j = r.json()
        except Exception as e:
            return {'error_response':{'code':15,'msg':'Error','sub_code':'SYSTEM','sub_msg':str(e)}}
        
        if j.get('Code') == 'OK':
            return {
                'alibaba_aliqin_fc_sms_num_send_response': {
                    'result': {'err_code': '0', 'model': j.get('BizId', ''), 'success': True},
                    'request_id': j.get('RequestId', '')
                }
            }
        else:
            return {
                'error_response': {
                    'code': 15, 'msg': 'Remote service error',
                    'sub_code': j.get('Code', ''), 'sub_msg': j.get('Message', ''),
                    'request_id': j.get('RequestId', '')
                }
            }

    def log_message(self, *a): pass

if __name__ == '__main__':
    log("Starting on :8082")
    HTTPServer(('127.0.0.1', 8082), Handler).serve_forever()
