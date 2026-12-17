import json
import os
import socket
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
os.environ["CAGILITY_POLICY"] = os.path.join(HERE, "..", "..", "tests", "policy.toml")
import cagility  # noqa: E402

CERTS = os.path.join(HERE, "..", "..", "tests", "certs")


class EchoTest(unittest.TestCase):
    def test_echo_under_hybrid(self):
        self.assertEqual(json.loads(cagility.policy_json())["profile"], "hybrid")
        srv = cagility.Server(os.path.join(CERTS, "server.pem"), os.path.join(CERTS, "server.key"))
        a, b = socket.socketpair()

        def serve():
            with srv.accept(a) as c:
                c.write(c.read(4))

        t = threading.Thread(target=serve)
        t.start()
        with cagility.client(b, "localhost") as c:
            c.write(b"ping")
            self.assertEqual(c.read(4), b"ping")
            self.assertTrue(c.info().startswith("TLSv1_3 X25519MLKEM768 "), c.info())
        t.join()

    def test_bad_cert_path_raises(self):
        with self.assertRaises(cagility.Error):
            cagility.Server("/nonexistent.pem", "/nonexistent.key")


if __name__ == "__main__":
    unittest.main()
