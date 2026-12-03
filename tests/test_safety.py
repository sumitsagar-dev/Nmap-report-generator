import unittest
from safety import validate_lab_target


class SafetyTests(unittest.TestCase):
    def test_lab_ip_is_accepted(self):
        self.assertEqual(str(validate_lab_target("192.168.56.10")), "192.168.56.10")

    def test_outside_ip_is_rejected(self):
        with self.assertRaises(ValueError): validate_lab_target("8.8.8.8")

    def test_invalid_ip_is_rejected(self):
        with self.assertRaises(ValueError): validate_lab_target("not-an-ip")
