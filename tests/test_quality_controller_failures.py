import json
import unittest
from unittest.mock import patch

import address_quality
import ip_quality as q
from pipe_client import MihomoPipe
from quality_retry import QualityRetry
import test_address_quality as fixture


class QualityControllerFailures(unittest.TestCase):
    def run_check(self, fault, family=None):
        channel=('tcp',9097,'test-secret')
        pipe=MihomoPipe()
        pipe._chan=channel
        state={'now':'REJECT','dns':0,'puts':[],'configs':0}
        def exchange(session, endpoint, path, timeout, method='GET', payload=None, **kwargs):
            self.assertEqual(endpoint,channel)
            group={'type':'Selector','all':['N','REJECT'],'now':state['now']}
            if path=='/proxies':
                return 200,json.dumps({'proxies':{'N':{'type':'SS'},q.PROBE_GROUP:group}}).encode()
            if path=='/configs':
                state['configs']+=1
                if fault=='configs' and state['now']=='N' and state.get('clean_done'):
                    raise TimeoutError('controller deadline exceeded')
                return 200,b'{"mode":"global"}'
            if path.startswith('/dns/query?'):
                state['dns']+=1
                raise TimeoutError('controller deadline exceeded')
            if path=='/proxies/'+q.PROBE_GROUP:
                if method=='GET':return 200,json.dumps(group).encode()
                self.assertEqual(method,'PUT')
                state['now']=payload['name']
                state['puts'].append(state['now'])
                if fault=='lost-select-reply' and state['now']=='N':raise TimeoutError('reply lost')
                if fault=='lost-reset-reply' and state['now']=='REJECT':raise TimeoutError('reply lost')
                return 204,b''
            self.fail(path)
        def request(p,host,path,*args,**kwargs):
            if host=='my.ippure.com':return b'{"ip":"1.1.1.1","fraudScore":12}',{}
            if host in ('ipv6.icanhazip.com','api6.ipify.org'):raise OSError('IPv6 EOF')
            if host=='my.ipin.io':
                if kwargs.get('family')==6:q.resolve_target(p,host,6)
                return b'{"ip":"1.1.1.1","city":"Test"}',{}
            if host=='cleanip.io':
                state['clean_done']=True
                return fixture.report('1.1.1.1'),{}
            self.fail(host)
        with patch.object(MihomoPipe,'_exchange',exchange), patch.object(q,'proxy_get',side_effect=request), \
             patch('cleanip_credentials.load_key',return_value='dummy' if fault in ('dns','configs') else ''), \
             fixture.authorized_client(request):
            try:r=address_quality.collect_quality(pipe,'N',family=family)
            except ValueError:
                if fault!='lost-select-reply':raise
                r={}
        return r,state

    def test_optional_dns_timeout_preserves_scores_and_stops_after_one_retry(self):
        cache=q.QualityCache()
        retry=QualityRetry()
        for now in (0,15):
            self.assertTrue(cache.begin('node',retry.due('node',now)))
            if retry.due('node',now):retry.consume('node')
            r,state=self.run_check('dns')
            self.assertFalse(r.get('cancelled'))
            self.assertEqual(r['ippure']['score'],12)
            self.assertEqual(r['cleanip']['ip'],'1.1.1.1')
            self.assertEqual(state['now'],'REJECT')
            self.assertEqual(state['dns'],1)
            cache.finish('node',r)
            retry.completed('node',r,now)
            self.assertFalse(cache.begin('node'))
        self.assertFalse(retry.due('node',1000))

    def test_unreadable_configs_is_an_error_and_keeps_verified_scores(self):
        r,state=self.run_check('configs',4)
        self.assertFalse(r.get('cancelled'))
        self.assertIn('request',r['errors'])
        self.assertEqual(r['cleanip']['ip'],'1.1.1.1')
        self.assertEqual(state['now'],'REJECT')

    def test_selector_write_may_have_succeeded_despite_timeout(self):
        for fault in ('lost-select-reply','lost-reset-reply'):
            with self.subTest(fault=fault):
                _,state=self.run_check(fault,4)
                self.assertEqual(state['puts'],['N','REJECT'])
                self.assertEqual(state['now'],'REJECT')

    def test_dns_auth_error_still_invalidates_session(self):
        p=MihomoPipe()
        p._chan=('tcp',9097,'secret')
        with patch.object(p,'_exchange',return_value=(403,b'{}')):
            self.assertIsNone(p.get('/dns/query?name=my.ipin.io&type=AAAA'))
        self.assertIsNone(p._chan)

    def test_cleanup_does_not_override_another_selection(self):
        p=MihomoPipe()
        p._chan=('tcp',9097,'secret')
        payload=b'{"type":"Selector","all":["A","B","REJECT"],"now":"B"}'
        with patch.object(p,'_exchange',return_value=(200,payload)) as send:
            self.assertTrue(p.reset_probe_if_selected('A'))
        self.assertEqual(send.call_count,1)
        self.assertNotIn('PUT',str(send.call_args))

    def test_confirmed_direct_mode_before_select_is_a_real_cancellation(self):
        pipe,*_=fixture.AddressTests().setup_case()
        pipe.configs.return_value={'mode':'direct'}
        r=address_quality.collect_quality(pipe,'N')
        self.assertTrue(r['cancelled'])
        pipe.select_probe_node.assert_not_called()
