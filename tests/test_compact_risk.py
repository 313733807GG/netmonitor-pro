import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from app import NetMonitorWidget
from cleanip_details import ReportParser, negative_labels, risk_line
from cleanip_mcp import parse_result
from location_names import location_display
from test_cleanip_mcp import sample


class CompactRiskTests(unittest.TestCase):
    def test_abuse_and_reports_before_network_characteristics(self):
        raw=sample()
        raw['structuredContent']['risk'].update(abuser=True,abuse_reports=4,vpn=True)
        clean=parse_result(raw,'1.1.1.1')
        value,tip=risk_line({'cleanip':clean,'ippure':{'ip':'1.1.1.1','residential':False}})
        self.assertEqual(value,'滥用、举报记录、VPN、非住宅 IP')
        self.assertIn('CleanIP 1.1.1.1',tip)
        self.assertIn('IPPure 1.1.1.1',tip)

    def test_only_face_values_are_shown_for_active_chips(self):
        parser=ReportParser()
        for label,status,value in [('DNSBL','hit','2 份'),('近 90 天举报','hit','3 条'),('本地威胁','clear','0 条')]:
            parser.feed(f'<button class="risk-chip risk-chip--{status}" title="其他隐藏记录 9 条">'
                        f'<span class="risk-chip__label">{label}</span><b class="risk-chip__value">{value}</b></button>')
        data={'risk_details':{'items':parser.items},'api_evidence':{'findings':[{'severity':'high','title':'内部依据'}]}}
        self.assertEqual(negative_labels(data),['DNSBL 2 份','近 90 天举报 3 条'])

    def test_unknown_clean_and_old_are_distinct(self):
        clean=parse_result(sample(),'1.1.1.1')
        self.assertEqual(risk_line({'cleanip':clean})[0],'未检出')
        self.assertEqual(risk_line({'errors':{'cleanip':'timeout'}})[0],'未取得')
        self.assertEqual(risk_line({'cleanip':clean,'refresh_errors':{'cleanip':'timeout'}})[0],'未取得')
        self.assertEqual(risk_line(None,True)[0],'检测中')

    def test_no_leak_from_another_family_or_old_ip(self):
        old={'source':'cleanip','data':{'ip':'8.8.8.8','flags':'黑名单'}}
        clean=parse_result(sample(),'1.1.1.1')
        result={'mode':'4','cleanip':clean,'observed_ips':['1.1.1.1','2001:4860::1'],
                'observations':[old,{'source':'ippure','data':{'ip':'2001:4860::1','broadcast':True}}],
                'node_evidence':[old]}
        self.assertEqual(risk_line(result)[0],'未检出')

    def test_reactivated_api_score_prompts_once_even_for_zero(self):
        raw=sample()
        raw['structuredContent']['risk_score']=0
        clean=parse_result(raw,'1.1.1.1')
        self.assertEqual(clean['risk'],0)
        d=dict(api_on=True,tun_on=True,mode='rule',ai_target_state='confirmed',ai_node='N',profile_id='p')
        w=SimpleNamespace(quality_cache=Mock(),quality_evidence=Mock(),_last_data=d,_shutting_down=False,
                          _render_quality=Mock(),_show_toast=Mock())
        for _ in range(2):
            NetMonitorWidget._quality_done(w,('p','N'),{'cleanip':clean})
        w._show_toast.assert_called_once()
        for invalid in (True,101,'3',None):
            raw['structuredContent']['risk_score']=invalid
            self.assertIsNone(parse_result(raw,'1.1.1.1')['risk'])

    def test_shared_region_city_disagreement_marks_full_address(self):
        for country,region,first,second,want in (
            ('United States','California','West Covina','La Puente','加利福尼亚州 · 洛杉矶县'),
            ('Taiwan','Changhua','Changhua','Yuanlin','台湾 · 彰化县'),
            ('Germany','Bayern','München','Nürnberg','Bayern · Nürnberg')):
            a={'country':country,'region':region,'city':first}
            b=dict(a,city=second)
            label,tip=location_display({'ippure':{'ip':'1.1.1.1','location':a},
                                        'cleanip':{'ip':'1.1.1.1','location':b}})
            self.assertEqual(label,want)
            self.assertIn('CleanIP',tip)
