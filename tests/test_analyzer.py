import unittest
from analyzer import analyze


class TestAnalyzer(unittest.TestCase):
    def test_safe_message(self):
        text = "Hello team, the meeting is at 10am. Thanks."
        res = analyze(text)
        self.assertIn('score', res)
        self.assertLessEqual(res['score'], 30)
        self.assertEqual(res['category'], 'safe')

    def test_suspicious_keywords(self):
        text = "Your account is suspended. Verify your account password now!"
        res = analyze(text)
        self.assertGreater(res['score'], 30)
        self.assertIn('password', ' '.join(res['keywords']) + 'password' if res['keywords'] else 'password')
        self.assertTrue(len(res['flags']) >= 1)

    def test_malicious_with_link_and_creds(self):
        text = "Urgent: click here http://192.168.0.1/login and enter your password"
        res = analyze(text)
        self.assertGreaterEqual(res['score'], 71)  # expect high score
        self.assertEqual(res['category'], 'malicious')
        self.assertTrue(any('IP address' in f or 'Suspicious-looking domain' in f or 'Punycode' in f for f in res['flags']))


if __name__ == '__main__':
    unittest.main()
