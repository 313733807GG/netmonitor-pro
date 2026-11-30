import unittest
from unittest.mock import patch

import address_quality as quality
from cleanip_mcp import parse_result
from location_names import location_display
from lookup_parsers import parse_ippure_page
from quality_retry import QualityRetry
import test_address_quality as fixtures
from test_cleanip_mcp import sample


def result(a,b):
    return {'ippure':{'ip':'1.1.1.1','location':a},'cleanip':{'ip':'1.1.1.1','location':b}}


class LocationEvidenceTests(unittest.TestCase):
    def test_full_table_selects_clean_city_and_names_matching_source(self):
        text=('IP\n1.1.1.1\nIP来源\n原生IP\nIP属性\n住宅IP\nIPPure系数\n9% 正常\n'
              'IP2Location\nUnited States, California, Los Angeles\nDB-IP\nUnited States, California, La Puente\n'
              'MaxMind\nUnited States, California, La Puente\nIPInfo.io\nUnited States, California, West Covina\n'
              'Bilibili\n美国，加利福尼亚州，拉蓬特')
        loc=parse_ippure_page(text,'1.1.1.1')['location']
        self.assertEqual(len(loc['alternatives']),5)
        label,tip=location_display(result(loc,{'country':'美国','region':'加利福尼亚州','city':'洛杉矶'}))
        self.assertEqual(label,'加利福尼亚州 · 洛杉矶县')
        self.assertRegex(tip,r'IP2Location：[^\n]+洛杉矶')
        self.assertRegex(tip,r'Bilibili：[^\n]+拉蓬特')

    def test_bilingual_pairs_are_scoped_to_this_cleanip_report(self):
        response=sample()
        response['structuredContent']['location']={'country':'美国','region':'加利福尼亚州','city':'某城','city_en':'Example City'}
        clean=parse_result(response,'1.1.1.1')['location']
        label,tip=location_display(result({'country':'United States','region':'California','city':'Example City'},clean))
        self.assertEqual(label,'加利福尼亚州 · 某城')
        self.assertIn('城市层级一致',tip)

    def test_taiwan_specificity_requires_positive_city_evidence(self):
        a={'country':'Taiwan','region':'Taiwan','city':'Taipei'}
        b={'country':'台湾'}
        label,tip=location_display(result(a,b))
        self.assertEqual(label,'台湾 · 台北市')
        self.assertIn('下级地名由 IPPure 提供',tip)
        a['alternatives']=[dict(a,city='Tainan')]
        self.assertEqual(location_display(result(a,b))[0],'台湾')
        self.assertEqual(location_display(result({'country':'Taiwan'},b))[0],'台湾')

    def test_single_api_row_does_not_speak_for_the_full_web_table(self):
        r=result({'country':'United States','region':'California','city':'La Puente'},
                 {'country':'美国','region':'加利福尼亚州','city':'洛杉矶'})
        r['ippure']['query_method']='公开出口接口（实际出口已核实）'
        label,tip=location_display(r)
        self.assertEqual(label,'加利福尼亚州 · 洛杉矶县')
        self.assertIn('网页其他来源未取得',tip)

    def test_different_ip_cannot_corroborate_even_on_same_node(self):
        r=result({'city':'West Covina'},{'city':'洛杉矶'})
        r.update(node='node',route_verified=True)
        r['ippure']['ip']='8.8.8.8'
        self.assertIn('IP 不同',location_display(r)[1])
        r['node_evidence']=[{'source':'ippure','data':{'ip':'1.1.1.1','location':{'city':'Los Angeles'}}}]
        self.assertIn('城市层级一致',location_display(r)[1])


class DiscoveryTests(unittest.TestCase):
    def test_auto_publishes_verified_ipv4_before_any_ipv6_request(self):
        pipe,request,_,calls,_=fixtures.AddressTests().setup_case(True)
        events=[]
        def received(r):
            if r.get('cleanip'):events.append((r['cleanip']['ip'],tuple(calls)))
        with patch.object(quality.q,'proxy_get',side_effect=request),fixtures.authorized_client(request):
            quality.collect_quality(pipe,'N',on_progress=received)
        self.assertEqual(events[0][0],'1.1.1.1')
        self.assertFalse(any('ipv6' in host for host,path in events[0][1]))

    def test_family_backup_succeeds_and_cleanip_barrier_stays_blocked(self):
        pipe,base,_,calls,_=fixtures.AddressTests().setup_case()
        hosts=[]
        def request(pipe,host,path,*args,**kwargs):
            hosts.append(host)
            if host in ('my.ippure.com','ipv4.icanhazip.com'):raise TimeoutError('timeout')
            if host=='api.ipify.org':return b'8.8.8.8',{}
            return base(pipe,host,path,*args,**kwargs)
        with patch.object(quality.q,'proxy_get',side_effect=request),fixtures.authorized_client(request):
            r=quality.collect_quality(pipe,'N',family=4,cache={'cleanip_barrier':'CleanIP API HTTP 429'})
        self.assertEqual(r['discovery']['ips'],{'4':'8.8.8.8'})
        self.assertEqual(hosts,['my.ippure.com','ipv4.icanhazip.com','api.ipify.org','my.ipin.io'])
        self.assertIn('429',r['errors']['cleanip'])

    def test_unavailable_address_logs_failures_and_retries_once(self):
        pipe,*_=fixtures.AddressTests().setup_case()
        with patch.object(quality.q,'proxy_get',side_effect=OSError('unavailable')):
            r=quality.collect_quality(pipe,'N',family=4)
        self.assertTrue(r['address_missing'])
        self.assertIn('api.ipify.org',r['discovery']['errors']['4'])
        self.assertEqual(set(r['fallback_errors']),{'ippure'})
        retry=QualityRetry()
        retry.completed('k',r,now=0)
        self.assertTrue(retry.due('k',now=15))
        retry.consume('k')
        retry.completed('k',r,now=16)
        self.assertFalse(retry.due('k',now=100))
