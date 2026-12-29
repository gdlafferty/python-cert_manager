"""Define the unit tests for version 3 of the API in the cert_manager.ssl.SSL class."""

from itertools import islice

import responses
from requests.exceptions import HTTPError
from responses import matchers

from cert_manager import CreationResponseError, PendingError
from cert_manager.ssl import SSL

from .lib.testbase import APITestCase


class TestSSLv3(APITestCase):
    """Serve as a Base class for all tests of version 3."""

    def setUp(self):  # noqa: N802
        """Initialize the class."""
        super().setUp()

        self.v1_url = f"{self.base_url}/ssl/v1"
        self.url = f"{self.base_url}/ssl/v3"
        self.v1 = SSL(client=self.client, api_version="v1")
        self.ssl = SSL(client=self.client, api_version="v3")


class TestList(TestSSLv3):
    """Test the list and count methods."""

    def add_pages(self, *sizes, size=200):
        """Mock a server that requires "page" and has the provided number of results on each one."""
        for page, count in enumerate(sizes):
            responses.add(
                responses.GET, self.url, json=[{"sslId": f"{page}-{num}"} for num in range(count)],
                match=[matchers.query_param_matcher({"size": size, "page": page, "filter": "status=Issued"})],
            )

    @responses.activate
    def test_pages(self):
        """Return each certificate once and stop at the end."""
        self.add_pages(200, 200, 7)
        certs = [cert["sslId"] for cert in islice(self.ssl.list(filter="status=Issued"), 5000)]

        self.assertEqual(len(certs), 407)
        self.assertEqual(len(set(certs)), 407)

    @responses.activate
    def test_exact_page(self):
        """Stop when the last page with results is full."""
        self.add_pages(2, 0, size=2)

        self.assertEqual(len(list(self.ssl.list(filter="status=Issued", size=2))), 2)

    def test_bad_arguments(self):
        """Raise an exception immediately for arguments that would return the wrong results."""
        for kwargs in ({"position": 200}, {"size": 201}, {"size": 0}):
            self.assertRaises(ValueError, self.ssl.list, **kwargs)

    @responses.activate
    def test_count(self):
        """Return the total from the header."""
        responses.add(responses.GET, self.url, json=[{}], headers={"X-Total-Count": "407"})

        self.assertEqual(self.ssl.count(filter="status=Issued"), 407)


class TestCollect(TestSSLv3):
    """Test the collect method."""

    @responses.activate
    def test_format_is_parameter(self):
        """Send the format as a parameter."""
        responses.add(
            responses.GET, f"{self.url}/collect/12", body="PEM",
            match=[matchers.query_param_matcher({"format": "x509R"})],
        )

        self.assertEqual(self.ssl.collect(12, "x509R"), "PEM")

    @responses.activate
    def test_binary(self):
        """Return bytes for the binary format."""
        responses.add(responses.GET, f"{self.v1_url}/collect/12/bin", body=b"\x30\x82\xff\x00")

        self.assertEqual(self.v1.collect(12, "bin"), b"\x30\x82\xff\x00")

    @responses.activate
    def test_errors(self):
        """Only report a certificate as pending if the failure could be about the certificate."""
        for status, error in ((400, PendingError), (404, PendingError), (401, HTTPError), (403, HTTPError),
                              (429, HTTPError), (500, HTTPError), (503, HTTPError)):
            responses.upsert(responses.GET, f"{self.v1_url}/collect/12/pem", status=status, json={})
            self.assertRaises(error, self.v1.collect, 12, "pem")


class TestEnroll(TestSSLv3):
    """Test the enroll, replace, and renew methods."""

    def setUp(self):  # noqa: N802
        """Mock the requests that are made before enrolling."""
        super().setUp()

        self.args = {"cert_type_name": "OV", "csr": "CSR\n", "term": 199, "org_id": 5}

    def add_types(self):
        """Mock the certificate types and custom fields."""
        responses.add(responses.GET, f"{self.url}/types", json=[{"id": 3, "name": "OV", "terms": [199]}])
        responses.add(responses.GET, f"{self.url}/customFields", json=[])
        responses.add(responses.POST, f"{self.url}/enroll", json={"sslId": 9, "renewId": "abc"})

    @responses.activate
    def test_enroll(self):
        """Send only the fields that are documented."""
        self.add_types()
        renew = {"state": "Scheduled", "daysBeforeExpiration": 30}
        result = self.ssl.enroll(
            **self.args, subject_alt_names=["a.com", "b.com"], dcv_mode="EMAIL", dcv_email="admin@a.com",
            comments="CHG123", auto_renew_details=renew,
        )

        self.assertEqual(result["sslId"], 9)
        self.assertEqual(self.sent(), {
            "orgId": 5, "csr": "CSR", "certType": 3, "term": 199, "subjAltNames": "a.com,b.com", "comments": "CHG123",
            "dcvMode": "EMAIL", "dcvEmail": "admin@a.com", "autoRenewDetails": renew,
        })

    @responses.activate
    def test_enroll_defaults(self):
        """Leave out anything that was not provided."""
        self.add_types()
        self.ssl.enroll(**self.args)

        self.assertEqual(self.sent(), {
            "orgId": 5, "csr": "CSR", "certType": 3, "term": 199, "dcvMode": "CNAME",
            "comments": f"Enrolled by {self.client.user_agent}",
        })

    @responses.activate
    def test_enroll_bad_dcv_mode(self):
        """Raise an exception before enrolling if the DCV mode is not valid."""
        self.add_types()

        self.assertRaises(ValueError, self.ssl.enroll, **self.args, dcv_mode="DNS")
        self.assertNotIn("POST", [call.request.method for call in responses.calls])

    @responses.activate
    def test_replace(self):
        """Send only the fields that were provided."""
        responses.add(responses.POST, f"{self.url}/replace/12", status=204)
        self.ssl.replace(cert_id=12, csr="CSR", reason="New key", subject_alt_names="a.com, b.com", dcv_mode="TXT")

        self.assertEqual(self.sent(), {
            "csr": "CSR", "reason": "New key", "subjectAlternativeNames": ["a.com", "b.com"], "dcvMode": "TXT",
        })
        self.assertRaises(ValueError, self.ssl.replace, cert_id=12, csr="CSR", reason="")

    @responses.activate
    def test_renew(self):
        """Send a JSON object even if it is empty."""
        responses.add(responses.POST, f"{self.url}/renewById/12", json={"sslId": 13})

        self.assertEqual(self.ssl.renew(12), {"sslId": 13})
        self.assertEqual(self.sent(), {})
        self.ssl.renew(12, csr="CSR", dcv_mode="AUTO")
        self.assertEqual(self.sent(), {"csr": "CSR", "dcvMode": "AUTO"})

    def test_unknown_argument(self):
        """Raise an exception for a misspelled argument, which could leave out names if it was ignored."""
        for ssl in (self.v1, self.ssl):
            self.assertRaisesRegex(ValueError, "subject_alt_name", ssl.enroll, **self.args, subject_alt_name="a.com")
            self.assertRaisesRegex(ValueError, "subject_alt_name", ssl.replace, cert_id=12, subject_alt_name="a.com")


class TestRevoke(TestSSLv3):
    """Test the revoke methods."""

    @responses.activate
    def test_reason_code(self):
        """Accept the reason code as a string or a number and send it as a string."""
        responses.add(responses.POST, f"{self.url}/revoke/12", status=204)
        for code in ("1", 1):
            self.assertEqual(self.ssl.revoke(12, reason="x" * 512, reason_code=code), {})
            self.assertEqual(self.sent()["reasonCode"], "1")

    @responses.activate
    def test_by_serial(self):
        """Use version 3 even if the object was created for version 1."""
        responses.add(responses.POST, f"{self.url}/revoke/serial/00AB", status=204)
        self.v1.revoke_by_serial("00AB", reason="Leaked", reason_code="1")

        self.assertEqual(self.sent(), {"reason": "Leaked", "reasonCode": "1"})

    def test_bad_arguments(self):
        """Raise an exception for reasons that are not accepted by the API."""
        for kwargs in ({"reason": ""}, {"reason": "x" * 513}, {"reason": "x", "reason_code": "2"}):
            self.assertRaises(ValueError, self.ssl.revoke, 12, **kwargs)

    def test_v3_only_arguments(self):
        """Raise an exception instead of letting an older version ignore the argument."""
        self.assertRaises(ValueError, self.v1.revoke, 12, reason="Leaked", reason_code="1")
        self.assertRaises(ValueError, self.v1.renew, 12, csr="CSR")
        self.assertRaises(ValueError, self.v1.replace, cert_id=12, dcv_mode="TXT")
        self.assertRaises(ValueError, self.v1.enroll, dcv_email="admin@a.com")


class TestLifecycle(TestSSLv3):
    """Test the approve, decline, and update methods."""

    @responses.activate
    def test_approve_and_decline(self):
        """Send the message to the matching URL."""
        for method in ("approve", "decline"):
            responses.add(responses.POST, f"{self.url}/{method}/12", status=204)
            self.assertEqual(getattr(self.v1, method)(12, "CHG123"), {})
            self.assertEqual(self.sent(), {"message": "CHG123"})
            self.assertRaises(ValueError, getattr(self.v1, method), 12, "")

    @responses.activate
    def test_update(self):
        """Send the certificate ID with the fields to update."""
        responses.add(responses.PUT, self.url, json={"id": 12})

        self.assertEqual(self.v1.update(12, suspendNotifications=True), {"id": 12})
        self.assertEqual(self.sent(), {"sslId": 12, "suspendNotifications": True})


class TestKeygen(TestSSLv3):
    """Test the methods for private keys that Sectigo's software generates."""

    @responses.activate
    def test_enroll(self):
        """Send the documented fields, without a CSR."""
        responses.add(responses.GET, f"{self.url}/types", json=[{"id": 3, "name": "OV", "terms": [199]}])
        responses.add(responses.GET, f"{self.url}/customFields", json=[])
        responses.add(responses.POST, f"{self.url}/enroll-keygen", json={"sslId": 9})
        result = self.ssl.enroll_with_keygen(
            cert_type_name="OV", term=199, org_id=5, common_name="a.com", algorithm="EC", key_param="P-256",
            hsm_only=False,
        )

        self.assertEqual(result, {"sslId": 9})
        self.assertEqual(self.sent(), {
            "orgId": 5, "certType": 3, "term": 199, "dcvMode": "CNAME", "commonName": "a.com", "algorithm": "EC",
            "keyParam": "P-256", "hsmOnly": False, "comments": f"Enrolled by {self.client.user_agent}",
        })

    def test_unknown_argument(self):
        """Raise an exception for a misspelled argument, which could make the key less secure if it was ignored."""
        self.assertRaisesRegex(ValueError, "hsmOnly", self.ssl.enroll_with_keygen, common_name="a.com", hsmOnly=True)
        self.assertRaisesRegex(ValueError, "csr", self.ssl.enroll_with_keygen, common_name="a.com", csr="CSR")

    @responses.activate
    def test_keystore_link(self):
        """Protect the download only if there is a password."""
        responses.add(responses.POST, f"{self.url}/keystore/12/p12aes", json={"link": "https://agent.example.com/x"})

        self.assertEqual(self.ssl.get_keystore_link(12, "p12aes"), {"link": "https://agent.example.com/x"})
        self.assertEqual(self.sent(), {})
        self.ssl.get_keystore_link(12, "p12aes", passphrase="secret")
        self.assertEqual(self.sent(), {"passphrase": "secret"})
        self.assertRaises(ValueError, self.ssl.get_keystore_link, 12, "zip")


class TestRecords(TestSSLv3):
    """Test the methods that only change what SCM knows about a certificate."""

    @responses.activate
    def test_mark_renewed(self):
        """Send the order number as a string, although other methods return it as a number."""
        responses.add(responses.POST, f"{self.url}/renew/manual/12", status=204)

        self.assertEqual(self.ssl.mark_renewed(12), {})
        self.assertEqual(self.sent(), {})
        self.ssl.mark_renewed(12, new_cert_id=13, order_number=1234)
        self.assertEqual(self.sent(), {"id": 13, "orderNumber": "1234"})

    @responses.activate
    def test_mark_revoked(self):
        """Require something that identifies a certificate."""
        responses.add(responses.POST, f"{self.url}/revoke/manual", status=204)

        self.assertEqual(self.ssl.mark_revoked(12, reason_code=4), {})
        self.assertEqual(self.sent(), {"certId": 12, "reasonCode": "4"})
        self.ssl.mark_revoked(serial_number="00AB", issuer="CN=Example")
        self.assertEqual(self.sent(), {"serialNumber": "00AB", "issuer": "CN=Example"})
        self.assertRaises(ValueError, self.ssl.mark_revoked, serial_number="00AB")

    @responses.activate
    def test_delete_many(self):
        """Return the result of each certificate, and do not send more than the API accepts."""
        responses.add(responses.POST, f"{self.url}/delete", json=[{"id": 12, "outcome": "DELETED"}])

        self.assertEqual(self.ssl.delete_many(range(12, 13)), [{"id": 12, "outcome": "DELETED"}])
        self.assertEqual(self.sent(), {"ids": [12]})
        self.assertRaises(ValueError, self.ssl.delete_many, [])
        self.assertRaises(ValueError, self.ssl.delete_many, range(101))

    @responses.activate
    def test_locations(self):
        """Return the ID of a new location, which is only in the header of the response."""
        url = f"{self.url}/12/location"
        responses.add(responses.POST, url, status=201, headers={"Location": f"{url}/34"})
        responses.add(responses.POST, url, status=201)

        self.assertEqual(self.ssl.create_location(12, {"host": "a.com"}), {"id": 34})
        self.assertEqual(self.sent(), {"details": {"host": "a.com"}})
        self.assertRaises(CreationResponseError, self.ssl.create_location, 12, {"host": "a.com"})

    @responses.activate
    def test_includes(self):
        """Request additional fields, but not from an older version."""
        responses.add(responses.GET, f"{self.url}/12", json={"id": 12})

        self.assertEqual(self.ssl.get(12, includes="usage"), {"id": 12})
        self.assertEqual(self.urls(), [f"GET {self.url}/12?includes=usage"])
        self.assertRaises(ValueError, self.v1.get, 12, includes="usage")
