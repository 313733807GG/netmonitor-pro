import os
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtGui import QFont
from PySide6.QtWidgets import QApplication, QFrame, QGridLayout, QLabel, QVBoxLayout, QWidget

from app import NetMonitorWidget
from cleanip_mcp import parse_result
from ip_quality import quality_key
from location_names import location_display
from status_ui import AddressPriorityRow, LocationLabel, RiskContinuationLabel, RiskLabel
from test_cleanip_mcp import sample


IP = '1.1.1.1'


def pure(location, ip=IP):
    return {'ip': ip, 'score': 9, 'location': location}


class AddressSource2218Tests(unittest.TestCase):
    def clean(self, location, ip=IP):
        raw = sample(ip)
        raw['structuredContent']['location'] = location
        return parse_result(raw, ip)

    def test_cleanip_city_and_district_win_over_same_ip_ippure(self):
        clean = self.clean({'country': '美国', 'country_en': 'United States',
                            'region': '加利福尼亚州', 'region_en': 'California',
                            'city': '拉蓬特', 'city_en': 'La Puente',
                            'district': '示例区', 'district_en': 'Example District'})
        self.assertEqual(clean['location']['district'], '示例区')
        self.assertEqual(clean['location']['city_en'], 'La Puente')
        label, tip = location_display({
            'ippure': pure({'country': 'United States', 'region': 'California', 'city': 'West Covina'}),
            'cleanip': clean,
        })
        self.assertEqual(label, '加利福尼亚州 · 洛杉矶县')
        self.assertNotIn('分歧', label)
        self.assertIn('来源：CleanIP', tip)

    def test_same_county_different_city_still_uses_cleanip(self):
        label, _ = location_display({
            'ippure': pure({'country': 'Taiwan', 'region': 'Changhua', 'city': 'Changhua'}),
            'cleanip': self.clean({'country': '台湾', 'region': '彰化县', 'city': '员林市'}),
        })
        self.assertEqual(label, '台湾 · 彰化县')

    def test_cleanip_only_ippure_only_and_missing(self):
        cases = [
            ({'cleanip': self.clean({'country': '台湾', 'region': '台湾', 'city': '台北市'})},
             '台湾 · 台北市', '来源：CleanIP'),
            ({'ippure': pure({'country': 'United States', 'region': 'California', 'city': 'Los Angeles'}),
              'errors': {'cleanip': 'quota'}},
             '加利福尼亚州 · 洛杉矶县 · 洛杉矶', '来源：IPPure'),
            ({'ippure': {'ip': IP, 'location': {}}, 'cleanip': {'ip': IP, 'location': {}}},
             '地区未取得', '未提供'),
        ]
        for result, expected, note in cases:
            with self.subTest(expected=expected):
                label, tip = location_display(result)
                self.assertEqual(label, expected)
                self.assertIn(note, tip)

    def test_unique_contiguous_levels_are_supplemented(self):
        upper = {'country': '台湾', 'region': '彰化县'}
        detailed = {'country': 'Taiwan', 'region': 'Changhua', 'city': 'Yuanlin'}
        label, tip = location_display({'ippure': pure(detailed), 'cleanip': self.clean(upper)})
        self.assertEqual(label, '台湾 · 彰化县')
        self.assertIn('IPPure', tip)
        detailed['alternatives'] = [dict(detailed), dict(detailed, city='Tainan')]
        label, _ = location_display({'ippure': pure(detailed), 'cleanip': self.clean(upper)})
        self.assertEqual(label, '台湾 · 彰化县')
        us_detailed = {'country': 'United States', 'region': 'California', 'city': 'La Puente'}
        label, tip = location_display({'ippure': pure(us_detailed),
                                      'cleanip': self.clean({'country': '美国'})})
        self.assertEqual(label, '加利福尼亚州 · 洛杉矶县 · 拉蓬特')
        self.assertIn('IPPure', tip)
        self.assertNotIn('地址验证通过', tip)
        us_detailed['alternatives'] = [dict(us_detailed), dict(us_detailed, city='West Covina')]
        label, _ = location_display({'ippure': pure(us_detailed),
                                    'cleanip': self.clean({'country': '美国'})})
        self.assertEqual(label, '加利福尼亚州 · 洛杉矶县')

    def test_matching_city_verifies_even_when_districts_differ(self):
        label, tip = location_display({
            'ippure': pure({'country': 'United States', 'region': 'California',
                            'city': 'La Puente', 'district': 'IPPure District'}),
            'cleanip': self.clean({'country': '美国', 'region': '加利福尼亚州',
                                   'city': '拉蓬特', 'district': 'CleanIP 区'}),
        })
        self.assertEqual(label, '加利福尼亚州 · 洛杉矶县 · 拉蓬特')
        self.assertNotIn('分歧', label)
        self.assertIn('地址验证通过', tip)

    def test_different_current_ips_are_not_combined(self):
        result = {
            'observed_ips': [IP, '8.8.8.8'],
            'ippure': pure({'country': 'United States', 'region': 'California', 'city': 'West Covina'}),
            'cleanip': self.clean({'country': '美国', 'region': '加利福尼亚州', 'city': '拉蓬特'}, '8.8.8.8'),
        }
        label, tip = location_display(result)
        self.assertEqual(label, '加利福尼亚州 · 洛杉矶县 · 拉蓬特')
        self.assertNotIn('西科维纳', label)
        self.assertIn('未跨 IP 拼接', tip)

    def test_dynamic_exit_and_protocol_change_reject_old_location(self):
        old_clean = self.clean({'country': '美国', 'region': '加利福尼亚州', 'city': '拉蓬特'}, '8.8.8.8')
        current_pure = pure({'country': 'Japan', 'region': 'Tokyo', 'city': 'Edogawa'})
        result = {'observed_ips': [IP], 'mode': '4', 'ippure': current_pure, 'cleanip': old_clean,
                  'observations': [{'source': 'cleanip', 'data': old_clean},
                                   {'source': 'ippure', 'data': current_pure}]}
        self.assertEqual(location_display(result)[0], '东京 · 江户川')
        old_clean['ip'] = '2606:4700::1111'
        self.assertEqual(location_display(result)[0], '东京 · 江户川')

    def test_untranslated_levels_are_not_deleted(self):
        label, tip = location_display({'cleanip': self.clean({
            'country': 'Exampleland', 'region': 'Unknown Region', 'city': 'UnlistedPlace'})})
        self.assertEqual(label, 'Unknown Region · UnlistedPlace')
        self.assertIn('保留原文', tip)

    def test_staged_preview_replaces_ippure_with_cleanip(self):
        application = QApplication.instance() or QApplication([])
        data = {'api_on': True, 'tun_on': True, 'sp_on': False, 'mode': 'rule',
                'ai_target_state': 'confirmed', 'ai_node': 'N', 'profile_id': 'p', 'quality_mode': '4'}
        key = quality_key(data)
        first = pure({'country': 'United States', 'region': 'California', 'city': 'West Covina'})
        clean = self.clean({'country': '美国', 'region': '加利福尼亚州', 'city': '拉蓬特'})
        box = QWidget()
        self.addCleanup(box.close)
        continuation = RiskContinuationLabel()
        risk = RiskLabel(continuation)
        location = LocationLabel()
        context = SimpleNamespace(
            quality_cache=SimpleNamespace(results={}, pending=key),
            ip_type_badges=Mock(), lbl_flclash=QLabel(), lbl_location=location,
            proxy_box=box, quality_grid=QGridLayout(box), lbl_ippure=QLabel(), lbl_cleanip=QLabel(),
            risk_continuation=continuation, lbl_cleanrisk=risk,
        )
        context._quality_preview = (key, {'observed_ips': [IP], 'observations': [{'source': 'ippure', 'data': first}],
                                          'ippure': first, 'mode': '4'})
        NetMonitorWidget._render_quality(context, data)
        application.processEvents()
        self.assertEqual(location.full_text, '加利福尼亚州 · 洛杉矶县 · 西科维纳')
        context._quality_preview = (key, {'observed_ips': [IP], 'observations': [
            {'source': 'ippure', 'data': first}, {'source': 'cleanip', 'data': clean}],
            'ippure': first, 'cleanip': clean, 'mode': '4'})
        NetMonitorWidget._render_quality(context, data)
        application.processEvents()
        self.assertEqual(location.full_text, '加利福尼亚州 · 洛杉矶县')


class AddressGeometry2218Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.application = QApplication.instance() or QApplication([])
        cls.previous_font = cls.application.font()
        cls.application.setFont(QFont('Microsoft YaHei UI', 9))

    @classmethod
    def tearDownClass(cls):
        cls.application.setFont(cls.previous_font)

    def build_window(self, address, flags):
        host = QWidget()
        host.setFixedSize(380, 160)
        root = QVBoxLayout(host)
        root.setContentsMargins(8, 8, 8, 8)
        panel = QFrame()
        panel.setObjectName('panel')
        panel.setStyleSheet('#panel {background:#182433;border:1px solid #647084;} QLabel{background:transparent;}')
        root.addWidget(panel)
        panel_layout = QVBoxLayout(panel)
        panel_layout.setContentsMargins(10, 8, 10, 8)
        box = QFrame()
        panel_layout.addWidget(box)
        layout = QVBoxLayout(box)
        layout.setContentsMargins(10, 7, 10, 7)
        continuation = RiskContinuationLabel()
        first = RiskLabel(continuation)
        first.setStyleSheet('color:#FFFFFF;font-size:12.5px;font-weight:700;letter-spacing:0px;')
        continuation.setStyleSheet(first.styleSheet())
        location = LocationLabel()
        location.setStyleSheet('color:#57B5FF;font-size:13px;font-weight:600;letter-spacing:0px;')
        row = AddressPriorityRow(continuation, location)
        layout.addWidget(first)
        layout.addWidget(row)
        first.set_full_text('风险：' + flags)
        location.set_full_text(address)
        host.show()
        self.application.processEvents()
        row.request_layout()
        self.application.processEvents()
        return host, row, first, continuation, location

    def test_real_380px_visible_text_geometry_and_pixels(self):
        scenarios = [
            ('no_risk', '台湾 · 台北市', '未检出'),
            ('short_risk', '美国 · 加利福尼亚州 · 拉蓬特', 'VPN'),
            ('long_risks', '美国 · 加利福尼亚州 · 拉蓬特（分歧）',
             '滥用、举报记录、VPN、住宅代理、机房 IP、非原生 IP、DNSBL 2 份、近 90 天举报 3 条'),
            ('taiwan_three_levels', '台湾 · 彰化县 · 员林市', '滥用、举报记录、VPN、住宅代理'),
            ('long_bilingual', '美国 · 加利福尼亚州 · La Puente · Unlisted District With A Long Name',
             '滥用、举报记录、VPN、住宅代理、机房 IP'),
        ]
        capture = os.environ.get('NETMONITOR_UI_CAPTURE_DIR')
        if capture:
            Path(capture).mkdir(parents=True, exist_ok=True)
        for name, address, flags in scenarios:
            with self.subTest(name=name):
                host, row, first, continuation, location = self.build_window(address, flags)
                try:
                    self.assertEqual(host.width(), 380)
                    self.assertEqual(row.width(), 322)
                    self.assertGreaterEqual(row.width(), 316)
                    self.assertEqual(location.full_text, address)
                    self.assertEqual(location.text(), address)
                    self.assertNotIn('…', location.text())
                    self.assertEqual(location.geometry().right() + 1, row.width())
                    natural = location.fontMetrics().horizontalAdvance(address)
                    if natural <= row.width():
                        self.assertEqual(location.width(), natural)
                        self.assertGreaterEqual(location.contentsRect().width(), natural)
                        self.assertEqual(location.height(), 20)
                    else:
                        self.assertEqual(location.width(), row.width())
                        self.assertGreater(location.height(), 20)
                        self.assertTrue(continuation.isHidden())
                    if continuation.text():
                        self.assertNotIn('…', continuation.text())
                        self.assertTrue(continuation.full_text.startswith(continuation.text()))
                        shown = continuation.text().split(' ')
                        self.assertNotIn('', shown)
                    if name == 'long_risks':
                        self.assertEqual(location.text(), '美国 · 加利福尼亚州 · 拉蓬特（分歧）')
                        self.assertLessEqual(natural, location.width())
                        self.assertGreater(continuation.full_text.count(' '), 0)
                    image = host.grab().toImage()
                    self.assertFalse(image.isNull())
                    colors = {image.pixelColor(x, y).rgba() for x in range(0, image.width(), 7)
                              for y in range(0, image.height(), 7)}
                    self.assertGreater(len(colors), 2)
                    if capture:
                        self.assertTrue(host.grab().save(str(Path(capture) / (name + '.png'))))
                finally:
                    host.close()
                    self.application.processEvents()


if __name__ == '__main__':
    unittest.main()
