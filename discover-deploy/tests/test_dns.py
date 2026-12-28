# tests/test_dns.py
import struct
import unittest

from ori_discover import netprobe

QNAME = "_ldap._tcp.dc._msdcs.corp.exemplo.com"


def build_response(qid, qname, target_bytes, port=389, rtype=33):
    header = struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0)
    question = netprobe.encode_dns_name(qname) + struct.pack("!HH", rtype, 1)
    rdata = struct.pack("!HHH", 0, 100, port) + target_bytes
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 33, 1, 300, len(rdata)) + rdata
    return header + question + answer


class DnsTests(unittest.TestCase):
    def test_resposta_com_nome_comprimido(self):
        packet = build_response(0x4242, QNAME, b"\xc0\x0c")
        records = netprobe.parse_srv_response(packet, 0x4242)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["target"], QNAME)
        self.assertEqual(records[0]["port"], 389)

    def test_nome_alvo_explicito(self):
        packet = build_response(0x1111, QNAME, netprobe.encode_dns_name("dc01.corp.exemplo.com"), port=88)
        records = netprobe.parse_srv_response(packet, 0x1111)
        self.assertEqual(records[0]["target"], "dc01.corp.exemplo.com")
        self.assertEqual(records[0]["port"], 88)

    def test_ignora_outros_tipos(self):
        header = struct.pack("!HHHHHH", 0x2222, 0x8180, 1, 1, 0, 0)
        question = netprobe.encode_dns_name(QNAME) + struct.pack("!HH", 33, 1)
        rdata = b"\x01\x02\x03\x04"
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, len(rdata)) + rdata
        self.assertEqual(netprobe.parse_srv_response(header + question + answer, 0x2222), [])

    def test_id_divergente(self):
        packet = build_response(0x3333, QNAME, b"\xc0\x0c")
        with self.assertRaises(ValueError):
            netprobe.parse_srv_response(packet, 0x9999)

    def test_pacote_curto(self):
        with self.assertRaises(ValueError):
            netprobe.parse_srv_response(b"\x00\x01", 1)


if __name__ == "__main__":
    unittest.main()