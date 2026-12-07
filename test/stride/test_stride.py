import csv
import json
from collections import Counter
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'script'))
import stride


class StrideTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.network = ROOT / 'data/network.json'
        cls.loader_output = ROOT / 'output/loader'
        cls.rules_path = ROOT / 'data/stride_cve_rules.json'
        cls.data, cls.graph, cls.audit, cls.rules, _ = stride.checked_inputs(cls.network, cls.loader_output, cls.rules_path)
        cls.model = stride.ThreatModel(cls.data, cls.graph, cls.audit, cls.rules['rules'])
        cls.rows = cls.model.enumerate()
        cls.by_id = {r['id']: r for r in cls.rows}

    def test_exact_dfd_coverage(self):
        self.assertEqual(len(self.rows), 330)
        self.assertEqual(len(self.model.coverage), 73)
        self.assertEqual(Counter(x['element_type'] for x in self.model.coverage), {'process': 27, 'data_store': 33, 'data_flow': 10, 'external_entity': 3})

    def test_unique_threat_ids_and_category_properties(self):
        self.assertEqual(len(self.by_id), len(self.rows))
        for row in self.rows:
            self.assertEqual(row['violated_property'], stride.CATEGORIES[row['category_code']][1])
            self.assertIn(row['category_code'], stride.APPLICABILITY[row['element_type']])
            self.assertTrue(row['description'] and row['rationale'] and row['preconditions'])

    def test_only_declared_flows(self):
        self.assertEqual({r['element'] for r in self.rows if r['element_type'] == 'data_flow'}, {f['id'] for f in self.data['network']['data_flows']})

    def test_missing_ssh_services(self):
        for f in ('F5', 'F6', 'F7'):
            for category in 'TID':
                self.assertEqual(self.by_id[f'TH-F-{f}-{category}']['feasibility'], stride.DEFERRED)

    def test_local_vulnerabilities_are_not_remote(self):
        for hid in ('H09', 'H11', 'H18', 'H20', 'H21', 'H25'):
            row = self.by_id[f'TH-P-{hid}-E']
            self.assertNotEqual(row['feasibility'], stride.SUPPORTED)
            self.assertEqual(row['direct_scenarios'], '')
        for hid in ('H20', 'H21'):
            self.assertEqual(self.by_id[f'TH-P-{hid}-E']['feasibility'], stride.DEFERRED)

    def test_scenario_specific_direct_evidence(self):
        a = self.by_id['TH-P-H13-E']
        self.assertEqual(a['feasibility'], stride.SUPPORTED)
        self.assertEqual(a['direct_scenarios'], 'S2')
        self.assertIn('FW12: H10 -> port 445', a['evidence'])
        b = self.by_id['TH-P-H04-I']
        self.assertEqual(b['feasibility'], stride.SUPPORTED)
        self.assertIn('S1', b['direct_scenarios'])
        self.assertIn('FW03: INTERNET -> port 443', b['evidence'])

    def test_unreachable_and_backdoor_prerequisites(self):
        for hid in ('H23','H24','H05'):
            self.assertEqual(self.by_id[f'TH-P-{hid}-E']['feasibility'], stride.DEFERRED)
        self.assertEqual(self.by_id['TH-P-H12-S']['feasibility'], stride.DEFERRED)

    def test_no_assumption_of_tls_failure(self):
        for f in ('F1','F9'):
            for c in 'TI':
                self.assertEqual(self.by_id[f'TH-F-{f}-{c}']['feasibility'], stride.DEFERRED)
        self.assertEqual(self.by_id['TH-F-F8-I']['feasibility'], stride.CONDITIONAL)

    def test_selected_threats_present(self):
        for tid in ('TH-P-H13-E','TH-P-H04-I','TH-P-H17-E','TH-P-H16-E','TH-P-H03-S'):
            self.assertEqual(self.by_id[tid]['feasibility'], stride.SUPPORTED)
            self.assertTrue(self.by_id[tid]['source_urls'])

    def test_service_matched_distinct_pairs(self):
        self.assertEqual(len({(src,dst) for dst, entries in self.model.incoming.items() for src,_,_ in entries}), 119)
        self.assertTrue(all(src != dst for dst, entries in self.model.incoming.items() for src,_,_ in entries))
        self.assertEqual(len(self.model.boundaries()),7)
        self.assertEqual(self.by_id['TH-F-F10-I']['trust_boundary_crossed'], 'server-lan -> mgmt')

    def test_stale_graph_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            modified = json.loads(json.dumps(self.graph))
            modified['edges'].pop()
            stride.write_json(out/'graph_model.json',modified)
            (out/'data_flow_audit.csv').write_bytes((self.loader_output/'data_flow_audit.csv').read_bytes())
            with self.assertRaisesRegex(ValueError,'stale'):
                stride.checked_inputs(self.network,out,self.rules_path)

    def test_stale_audit_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            (out/'graph_model.json').write_bytes((self.loader_output/'graph_model.json').read_bytes())
            modified = [dict(x) for x in self.audit]
            modified[0]['status'] = 'ALLOWED_SERVICE_UNDECLARED'
            stride.write_csv(out/'data_flow_audit.csv', list(modified[0]), modified)
            with self.assertRaisesRegex(ValueError,'stale'):
                stride.checked_inputs(self.network,out,self.rules_path)

    def test_duplicate_json_key_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            file = Path(d)/'invalid.json'
            file.write_text('{"a":1,"a":2}')
            with self.assertRaisesRegex(ValueError,'Duplicate JSON key'):
                stride.load_json(file)

    def test_output_partition_deterministic_and_read_only(self):
        inputs = [self.network,self.loader_output/'graph_model.json',self.loader_output/'data_flow_audit.csv',ROOT/'script/loader.py',ROOT/'script/visualization.py']
        before = {p:stride.sha256(p) for p in inputs}
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            summary = stride.run(self.network,self.loader_output,out,self.rules_path)
            active = stride.load_csv(out/'threat_table.csv')
            omitted = [r for r in self.rows if r['feasibility'] not in stride.ACTIVE]
            self.assertEqual({p.name for p in out.iterdir()}, {'threat_table.csv', 'threat_table.json'})
            self.assertEqual(summary['by_feasibility'], {'SUPPORTED':25,'CONDITIONAL':188,'DEFERRED':46,'EXCLUDED':71})
            self.assertEqual(len(active)+len(omitted),330)
            self.assertFalse({x['id'] for x in active} & {x['id'] for x in omitted})
            fields = ('id', 'element', 'stride_category', 'violated_property',
                      'description', 'trust_boundary_crossed')
            expected = [{k: r[k] for k in fields} for r in self.rows if r['feasibility'] in stride.ACTIVE]
            self.assertEqual(tuple(active[0]), fields)
            self.assertEqual(active, expected)
            exported_json = stride.load_json(out/'threat_table.json')
            self.assertTrue(all(tuple(r) == fields for r in exported_json))
            self.assertEqual(exported_json, expected)
        self.assertEqual(before,{p:stride.sha256(p) for p in inputs})


if __name__ == '__main__':
    unittest.main()
