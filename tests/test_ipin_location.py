import json
import unittest
from unittest.mock import patch

import address_quality as aq
from location_names import location_display
import test_address_quality as fixtures


def sample(city,region='California',country='US',ip='1.1.1.1'):
    return {'ip':ip,'location':{'country':country,'region':region,'city':city}}


class CrossSourceTests(unittest.TestCase):
    def test_shared_place_shared_county_and_cross_county(self):
        for first,second,want in (
            ('Hacienda Heights','Hacienda Heights','加利福尼亚州 · 洛杉矶县 · 哈仙达岗'),
            ('Hacienda Heights','West Covina','加利福尼亚州 · 洛杉矶县'),
            ('Irvine','Rancho Santa Margarita','加利福尼亚州 · 橙县'),
            ('La Puente','Irvine','加利福尼亚州 · 洛杉矶县 · 拉蓬特（分歧）'),
        ):
            with self.subTest(first=first,second=second):
                r={'cleanip':sample('','','美国'),'ippure':sample(first),'ipin':sample(second)}
                self.assertEqual(location_display(r)[0],want)

    def test_country_and_ip_isolation(self):
        r={'cleanip':sample('','','美国'),'ippure':sample('Irvine'),'ipin':sample('West Covina',ip='8.8.8.8')}
        label,tip=location_display(r)
        self.assertEqual(label,'加利福尼亚州 · 橙县 · 尔湾')
        self.assertIn('未跨 IP',tip)
        self.assertNotIn('西科维纳',tip)

    def test_taiwan_backfill_and_different_localities(self):
        a=sample('Huatan','','TW')
        for second,want in [('Huatan','台湾 · 彰化县 · 花坛乡'),('Yuanlin','台湾 · 彰化县')]:
            self.assertEqual(location_display({'ippure':a,'ipin':sample(second,'Changhua','TW')})[0],want)

    def test_unmapped_country_and_ambiguous_city(self):
        a=sample('Nürnberg','Bayern','DE')
        self.assertEqual(location_display({'ippure':a,'ipin':a})[0],'Bayern · Nürnberg')
        a=sample('Atlanta','Georgia','US')
        self.assertEqual(location_display({'ippure':a,'ipin':a})[0],'佐治亚州 · 亚特兰大')
        a=sample('West Covina','Other State','US')
        self.assertNotIn('洛杉矶县',location_display({'ipin':a})[0])

    def test_ipin_response_attached_only_after_exact_match(self):
        for returned in ('1.1.1.1','8.8.8.8'):
            p,request,_,_,state=fixtures.AddressTests().setup_case()
            def get(pipe,host,path,*args,**kwargs):
                if host=='my.ipin.io':
                    self.assertEqual(path,'/info')
                    return json.dumps({'ip':returned,'country':'US','city':'Irvine','region':'California'}).encode(),{}
                return request(pipe,host,path,*args,**kwargs)
            with patch.object(aq.q,'proxy_get',side_effect=get),fixtures.authorized_client(get):
                r=aq.collect_quality(p,'N',family=4)
            self.assertEqual(any(row['source']=='ipin' for row in r['observations']), returned=='1.1.1.1')
            self.assertTrue(r.get('ippure') and r.get('cleanip'))
            self.assertEqual(state['now'],'REJECT')
