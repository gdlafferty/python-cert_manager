"""Define the cert_manager.ssl.SMIME unit tests."""
# Don't warn about things that happen as that is part of unit testing
# pylint: disable=protected-access
# pylint: disable=invalid-name

import json

import responses
from requests import HTTPError
from responses.matchers import query_param_matcher
from testtools import TestCase

from cert_manager._helpers import PendingError, RevokedError
from cert_manager.smime import SMIME

from .lib.testbase import ClientFixture
from .test_certificates import TestCertificates


# pylint: disable=too-few-public-methods
class TestSMIME(TestCase):
    """Serve as a Base class for all tests of the Certificates class."""

    def setUp(self):  # pylint: disable=invalid-name
        """Initialize the class."""
        # Call the inherited setUp method
        super().setUp()

        # Make sure the Client fixture is created and setup
        self.cfixt = self.useFixture(ClientFixture())
        self.client = self.cfixt.client

        # Set some default values
        self.ep_path = "/smime"
        self.api_version = "v1"
        self.api_url = f"{self.cfixt.base_url}{self.ep_path}/{self.api_version}"


class TestInit(TestSMIME):
    """Test the class initializer."""

    def test_defaults(self):
        """Parameters should be set correctly inside the class using defaults."""
        end = SMIME(client=self.client)

        # Check all the internal values
        self.assertEqual(end._client, self.client)
        self.assertEqual(end._api_version, "v3")
        self.assertEqual(end._api_url, f"{self.cfixt.base_url}{self.ep_path}/v3")

    def test_version(self):
        """Parameters should be set correctly inside the class with a custom version."""
        version = "v2"
        api_url = f"{self.cfixt.base_url}{self.ep_path}/{version}"

        end = SMIME(client=self.client, api_version=version)

        # Check all the internal values
        self.assertEqual(end._client, self.client)
        self.assertEqual(end._api_version, version)
        self.assertEqual(end._api_url, api_url)


class TestList(TestSMIME):
    """Test the class list method."""

    @responses.activate
    def test_defaults(self):
        """Return all client certificate records."""
        # Setup the mocked response
        test_url = f"{self.api_url}?size=200&position=0"
        test_result = [
            {"subject": "fry@example.org"}, {"subject": "leila@example.org"},
            {"subject": "farnsworth@example.org"}, {"subject": "bender@example.org"}
        ]
        responses.add(responses.GET, test_url, json=test_result, status=200)

        smime = SMIME(client=self.client, api_version="v1")
        result = smime.list()

        # Verify all the query information
        data = []
        for res in result:
            data.append(res)
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, test_url)
        self.assertEqual(data, test_result)


class TestListByEmail(TestSMIME):
    """Test the class list_by_email method."""

    def setUp(self):
        """Initialize the class."""
        super().setUp()

        self.test_email = "zoidberg@example.org"
        self.api_version = "v2"     # this endpoint is in v2
        self.api_url = f"{self.cfixt.base_url}{self.ep_path}/{self.api_version}"
        self.test_url = f"{self.api_url}/byPersonEmail/{self.test_email}"

        self.test_result = [
            {"subject": "fry@example.org"}, {"subject": "leila@example.org"},
            {"subject": "farnsworth@example.org"}, {"subject": "bender@example.org"}
        ]

    @responses.activate
    def test_defaults(self):
        """Raise an exception when no email is passed."""
        smime = SMIME(client=self.client, api_version="v1")
        self.assertRaises(Exception, smime.list_by_email)

    @responses.activate
    def test_success(self):
        """Return the list of certificates of an email."""
        # Setup the mocked response
        responses.add(responses.GET, self.test_url, json=self.test_result, status=200)

        smime = SMIME(client=self.client, api_version="v1")
        result = smime.list_by_email(email=self.test_email)

        # Verify all the query information
        data = []
        for res in result:
            data.append(res)
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.test_url)
        self.assertEqual(data, self.test_result)

    @responses.activate
    def test_failure(self):
        """Raise an HTTPError exception if an error status code is returned."""
        # Setup the mocked response
        responses.add(responses.GET, self.test_url, json={}, status=404)

        # Call the function, expecting an exception
        smime = SMIME(client=self.client, api_version="v1")
        self.assertRaises(HTTPError, smime.list_by_email, email=self.test_email)

        # Verify all the query information
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.test_url)


# pylint: disable=too-many-instance-attributes
class TestEnroll(TestSMIME):
    """Test the enroll method."""

    def setUp(self):
        """Initialize the class."""
        super().setUp()

        self.test_email = "zoidberg.example.org"
        self.test_first_name = "Dr."
        self.test_last_name = "Zoidberg"

        self.test_org = 1234
        self.test_term = 365

        # This also needs to get types, so we'll need to mock that call too
        self.test_types_url = f"{self.api_url}/types"
        self.types_data = [
            {
                "id": 15702, "name": "Sectigo SMIME", "description": "", "terms": [365],
                "keyTypes": {"RSA": ["2048", "3072", "4096", "8192"]}, "useSecondaryOrgName": False,
            },
        ]
        self.test_ct_name = "Sectigo SMIME"

        # This also needs to get custom fields, so we'll mock out that call too
        self.test_customfields_url = f"{self.api_url}/customFields"
        self.cf_data = [
            {"id": 57, "name": "testName", "mandatory": False},
            {"id": 59, "name": "testName2", "mandatory": False},
        ]
        self.cf_data_mandatory = [
            {"id": 57, "name": "testName", "mandatory": True},
            {"id": 59, "name": "testName2", "mandatory": False},
        ]
        self.test_cf = [{"name": "testName", "value": "testValue"}]

        self.test_url = f"{self.api_url}/enroll"
        self.test_csr = TestCertificates.fake_csr()

        self.test_result = json.dumps({"orderNumber": 123456, "backendCertId": "123456"})

    def test_defaults(self):
        """Raise an exception when no params are passed."""
        smime = SMIME(client=self.client, api_version="v1")
        self.assertRaises(Exception, smime.enroll)

    @responses.activate
    def test_success(self):
        """Return a JSON if a 200-level status code is returned with data."""
        # Setup the mocked response
        # We need to mock the /types and /customFields URLs as well
        # since SMIME.types and SMIME.custom_fields are called from enroll
        responses.add(responses.GET, self.test_types_url, json=self.types_data, status=200)
        responses.add(responses.GET, self.test_customfields_url, json=self.cf_data, status=200)

        responses.add(responses.POST, self.test_url, body=self.test_result, status=200)

        # Call the function
        smime = SMIME(client=self.client, api_version="v1")
        resp = smime.enroll(
            cert_type_name=self.test_ct_name, csr=self.test_csr, term=self.test_term, org_id=self.test_org,
            email=self.test_email, first_name=self.test_first_name, last_name=self.test_last_name,
        )

        # Verify all the query information
        self.assertEqual(json.dumps(resp), self.test_result)
        self.assertEqual(len(responses.calls), 3)
        self.assertEqual(responses.calls[0].request.url, self.test_types_url)
        self.assertEqual(responses.calls[1].request.url, self.test_customfields_url)
        self.assertEqual(responses.calls[2].request.url, self.test_url)

    @responses.activate
    def test_bad_cert_type_name(self):
        """Raise an Exception if the cert_type_name was not found."""
        # Setup the mocked responses
        # We need to mock the /types and /customFields URLs as well
        # since Certificates.types and Certificate.custom_fields are called from enroll
        responses.add(responses.GET, self.test_types_url, json=self.types_data, status=200)
        responses.add(responses.GET, self.test_customfields_url, json=self.cf_data, status=200)
        responses.add(responses.POST, self.test_url, json=self.test_result, status=200)

        ct_name = "BadCert(SSL)"
        # Call the function, expecting an exception
        smime = SMIME(client=self.client, api_version="v1")
        self.assertRaises(
            Exception, smime.enroll, cert_type_name=ct_name, csr=self.test_csr,
            term=self.test_term, org_id=self.test_org, email=self.test_email,
            first_name=self.test_first_name, last_name=self.test_last_name,
        )

        # Verify all the query information
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.test_types_url)

    @responses.activate
    def test_bad_term(self):
        """Raise an Exception if the term was not valid."""
        # Setup the mocked responses
        # since Certificates.types and Certificate.custom_fields are called from enroll
        responses.add(responses.GET, self.test_types_url, json=self.types_data, status=200)
        responses.add(responses.GET, self.test_customfields_url, json=self.cf_data, status=200)
        responses.add(responses.POST, self.test_url, json=self.test_result, status=200)

        term = 1095
        # Call the function, expecting an exception
        smime = SMIME(client=self.client, api_version="v1")
        self.assertRaises(
            Exception, smime.enroll, cert_type_name=self.test_ct_name, csr=self.test_csr,
            term=term, org_id=self.test_org, email=self.test_email,
            first_name=self.test_first_name, last_name=self.test_last_name,
        )
        # Verify all the query information
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.test_types_url)

    @responses.activate
    def test_mandatory_custom_fields_success(self):
        """Return a 200-level status code if a mandatory custom field is included."""
        # Setup the mocked responses
        # We need to mock the /types and /customFields URLs as well
        # since Certificates.types and Certificate.custom_fields are called from enroll
        responses.add(responses.GET, self.test_types_url, json=self.types_data, status=200)
        responses.add(responses.GET, self.test_customfields_url, json=self.cf_data_mandatory, status=200)

        responses.add(responses.POST, self.test_url, json=self.test_result, status=200)

        # Call the function
        smime = SMIME(client=self.client, api_version="v1")
        resp = smime.enroll(
            cert_type_name=self.test_ct_name, csr=self.test_csr,
            term=self.test_term, org_id=self.test_org, email=self.test_email,
            first_name=self.test_first_name, last_name=self.test_last_name, custom_fields=self.test_cf,
        )

        # Verify all the query information
        self.assertEqual(resp, self.test_result)
        self.assertEqual(len(responses.calls), 3)
        self.assertEqual(responses.calls[0].request.url, self.test_types_url)
        self.assertEqual(responses.calls[1].request.url, self.test_customfields_url)
        self.assertEqual(responses.calls[2].request.url, self.test_url)


class TestCollect(TestSMIME):
    """Test the collect method."""

    def setUp(self):
        """Initialize the class."""
        super().setUp()

        self.test_id = 121212
        self.test_url = f"{self.api_url}/collect/{self.test_id}"

        self.test_cert = TestCertificates.fake_cert()

    def test_defaults(self):
        """Raise an exception when no certificate id is passed."""
        smime = SMIME(client=self.client, api_version="v1")
        self.assertRaises(Exception, smime.collect)

    @responses.activate
    def test_success(self):
        """Return a certificate if a 200-level status code is returned with data."""
        # Setup the mocked response
        responses.add(responses.GET, self.test_url, body=self.test_cert, status=200)

        # Call the function
        smime = SMIME(client=self.client, api_version="v1")
        resp = smime.collect(cert_id=self.test_id)

        # Verify all the query information
        self.assertEqual(resp, self.test_cert)
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.test_url)

    def test_no_cert_id(self):
        """Raise a ValueError exception if no cert_id is passed."""
        smime = SMIME(client=self.client, api_version="v1")
        self.assertRaises(ValueError, smime.collect, None)

    @responses.activate
    def test_pending(self):
        """Raise a PendingError exception if an Http error with the pending code in the body is returned."""
        # Setup the mocked response
        body = json.dumps({"code": PendingError.CODE, "description": "Certificate is not collectable."})
        responses.add(responses.GET, self.test_url, body=body, status=400)

        # Call the function, expecting an exception
        smime = SMIME(client=self.client, api_version="v1")
        self.assertRaises(PendingError, smime.collect, self.test_id)

        # Verify all the query information
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.test_url)

    @responses.activate
    def test_revoked(self):
        """Raise a RevokedError exception if an Http error with the pending code in the body is returned."""
        # Setup the mocked response
        body = json.dumps({"code": RevokedError.CODE, "description": "The Certificate has been revoked!"})
        responses.add(responses.GET, self.test_url, body=body, status=400)

        # Call the function, expecting an exception
        smime = SMIME(client=self.client, api_version="v1")
        self.assertRaises(RevokedError, smime.collect, self.test_id)

        # Verify all the query information
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.test_url)

    @responses.activate
    def test_failure(self):
        """Raise an HTTPError exception if an error status code is returned."""
        # Setup the mocked response
        responses.add(responses.GET, self.test_url, json={}, status=400)

        # Call the function, expecting an exception
        smime = SMIME(client=self.client, api_version="v1")
        self.assertRaises(HTTPError, smime.collect, self.test_id)

        # Verify all the query information
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.test_url)


class TestRenew(TestSMIME):
    """Test the renew method."""

    def setUp(self):
        """Initialize the class."""
        super().setUp()

        self.test_order_num = 123456789
        self.test_serial_num = 987654321
        self.api_version = "v2"     # this endpoint is in v2
        self.api_url = f"{self.cfixt.base_url}{self.ep_path}/{self.api_version}"
        self.test_order_url = f"{self.api_url}/renew/order/{self.test_order_num}"
        self.test_serial_url = f"{self.api_url}/renew/serial/{self.test_serial_num}"
        self.test_order_data = {'orderNumber': 123456789, 'backendCertId': '123456789'}
        self.test_serial_data = {'orderNumber': 987654321, 'backendCertId': '987654321'}

    def test_defaults(self):
        """Should raise an exception when no params are passed."""
        smime = SMIME(client=self.client, api_version="v1")
        self.assertRaises(Exception, smime.renew)

    def test_bad_params(self):
        """Should raise an exception when both order_num and serial_num are provided."""
        # Setup the mocked response
        responses.add(responses.POST, self.test_serial_url, json=self.test_serial_data, status=200)

        # Call the function
        smime = SMIME(client=self.client, api_version="v1")
        self.assertRaises(ValueError, smime.renew, order_num='123456789', serial_num='987654321')

    @responses.activate
    def test_order_success(self):
        """Renew by order ID should return a dict if a 200-level status code is returned."""
        # Setup the mocked response
        responses.add(responses.POST, self.test_order_url, json=self.test_order_data, status=200)

        # Call the function
        smime = SMIME(client=self.client, api_version="v1")
        data = smime.renew(order_num='123456789')

        # Verify all the query information
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.test_order_url)
        self.assertEqual(data, self.test_order_data)

    @responses.activate
    def test_serial_success(self):
        """Renew by serial number should return a dict if a 200-level status code is returned."""
        # Setup the mocked response
        responses.add(responses.POST, self.test_serial_url, json=self.test_serial_data, status=200)

        # Call the function
        smime = SMIME(client=self.client, api_version="v1")
        data = smime.renew(serial_num='987654321')

        # Verify all the query information
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.test_serial_url)
        self.assertEqual(data, self.test_serial_data)


class TestReplace(TestSMIME):
    """Test the replace method."""

    def setUp(self):
        """Initialize the class."""
        super().setUp()

        self.test_cert_id = 1234
        self.api_version = "v2"     # this endpoint is in v2
        self.api_url = f"{self.cfixt.base_url}{self.ep_path}/{self.api_version}"
        self.test_url = f"{self.api_url}/replace/order/{self.test_cert_id}"
        self.test_csr = TestCertificates.fake_csr()

    def test_defaults(self):
        """Raise an exception when no params are passed."""
        smime = SMIME(client=self.client, api_version="v1")
        self.assertRaises(Exception, smime.replace)

    @responses.activate
    def test_success(self):
        """Return nothing if a 200-level status code is returned."""
        # Setup the mocked response
        responses.add(responses.POST, self.test_url, body='', status=204)

        # Call the function
        smime = SMIME(client=self.client, api_version="v1")
        smime.replace(
            cert_id=self.test_cert_id, csr=self.test_csr,
        )

        # Verify all the query information
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.test_url)


class TestRevoke(TestSMIME):
    """Test the revoke by cert_id method."""

    def setUp(self):
        """Initialize the class."""
        super().setUp()

        self.test_cert_id = 1234
        self.test_url = f"{self.api_url}/revoke/order/{self.test_cert_id}"

    def test_defaults(self):
        """Raise an exception when no params are passed."""
        smime = SMIME(client=self.client, api_version="v1")
        self.assertRaises(Exception, smime.revoke)

    @responses.activate
    def test_success(self):
        """Return nothing if a 200-level status code is returned."""
        # Setup the mocked response
        responses.add(responses.POST, self.test_url, body='', status=204)

        # Call the function
        smime = SMIME(client=self.client, api_version="v1")
        smime.revoke(
            cert_id=self.test_cert_id, reason="Beacause",
        )

        # Verify all the query information
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.test_url)

    def test_no_cert_id(self):
        """Raise a ValueError exception if no cert_id is passed."""
        smime = SMIME(client=self.client, api_version="v1")
        self.assertRaises(ValueError, smime.revoke, None)

    def test_no_reason(self):
        """Raise a ValueError exception if the reason is left empty."""
        # Call the function, expecting an exception
        smime = SMIME(client=self.client, api_version="v1")
        self.assertRaises(ValueError, smime.revoke, self.test_cert_id)

    @responses.activate
    def test_failure(self):
        """Raise an HTTPError exception if an error status code is returned."""
        # Setup the mocked response
        responses.add(responses.POST, self.test_url, json={}, status=404)

        # Call the function, expecting an exception
        smime = SMIME(client=self.client, api_version="v1")
        self.assertRaises(HTTPError, smime.revoke, cert_id=self.test_cert_id, reason="Because")

        # Verify all the query information
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.test_url)


class TestRevokeByEmail(TestSMIME):
    """Test the revoke by email method."""

    def setUp(self):
        """Initialize the class."""
        super().setUp()

        self.test_email = "mom@example.org"
        self.test_url = f"{self.api_url}/revoke"

    def test_defaults(self):
        """Raise an exception when no params are passed."""
        smime = SMIME(client=self.client, api_version="v1")
        self.assertRaises(Exception, smime.revoke_by_email)

    @responses.activate
    def test_success(self):
        """Return nothing if a 200-level status code is returned."""
        # Setup the mocked response
        responses.add(responses.POST, self.test_url, body='', status=204)

        # Call the function
        smime = SMIME(client=self.client, api_version="v1")
        smime.revoke_by_email(
            email=self.test_email, reason="Beacause",
        )

        # Verify all the query information
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.test_url)

    def test_no_email(self):
        """Raise a ValueError exception if no email is passed."""
        smime = SMIME(client=self.client, api_version="v1")
        self.assertRaises(ValueError, smime.revoke_by_email, "")

    def test_no_reason(self):
        """Raise a ValueError exception if the reason is left empty."""
        # Call the function, expecting an exception
        smime = SMIME(client=self.client, api_version="v1")
        self.assertRaises(ValueError, smime.revoke_by_email, self.test_email)

    @responses.activate
    def test_failure(self):
        """Raise an HTTPError exception if an error status code is returned."""
        # Setup the mocked response
        responses.add(responses.POST, self.test_url, json={}, status=404)

        # Call the function, expecting an exception
        smime = SMIME(client=self.client, api_version="v1")
        self.assertRaises(HTTPError, smime.revoke_by_email, email=self.test_email, reason="Because")

        # Verify all the query information
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.test_url)


class TestReasonLength(TestSMIME):
    """Test the limit on the length of a reason."""

    @responses.activate
    def test_limit(self):
        """Accept a reason of exactly 512 characters, and nothing longer."""
        responses.add(responses.POST, f"{self.api_url}/revoke/order/12", status=204)
        responses.add(responses.POST, f"{self.api_url}/revoke", status=204)

        smime = SMIME(client=self.client, api_version="v1")
        for method, target in ((smime.revoke, 12), (smime.revoke_by_email, "a@example.org")):
            self.assertEqual(method(target, "x" * 512), {})
            self.assertRaises(ValueError, method, target, "x" * 513)


class TestVersion3(TestSMIME):
    """Test the methods whose requests differ in version 3 of the API."""

    @responses.activate
    def test_urls(self):
        """Use the version that each request is documented for."""
        smime = SMIME(client=self.client, api_version="v3")
        for http_method, path, method, kwargs in (
            (responses.GET, "v2/collect/12", smime.collect, {"cert_id": 12}),
            (responses.GET, "v3/byPersonEmail/a%2Bb%40example.org", smime.list_by_email, {"email": "a+b@example.org"}),
            (responses.POST, "v3/revoke/12", smime.revoke, {"cert_id": 12, "reason": "Leaked"}),
            (responses.POST, "v2/renew/order/34", smime.renew, {"order_num": "34"}),
        ):
            url = f"{self.cfixt.base_url}/smime/{path}"
            responses.add(http_method, url, json=[])
            method(**kwargs)
            self.assertEqual(responses.calls[-1].request.url, url)

    @responses.activate
    def test_enroll(self):
        """Leave out anything that was not provided."""
        url = f"{self.cfixt.base_url}/smime/v3"
        responses.add(responses.GET, f"{url}/types", json=[{"id": 3, "name": "Example", "terms": [365]}])
        responses.add(responses.GET, f"{url}/customFields", json=[])
        responses.add(responses.POST, f"{url}/enroll", json={"id": 12, "backendCertId": "34"})
        args = {"cert_type_name": "Example", "csr": "CSR\n", "term": 365, "org_id": 5, "email": "fry@example.org"}

        self.assertEqual(SMIME(client=self.client).enroll(**args), {"id": 12, "backendCertId": "34"})
        self.assertEqual(json.loads(responses.calls[-1].request.body), {
            "certType": 3, "csr": "CSR", "term": 365, "orgId": 5, "email": "fry@example.org",
        })
        self.assertRaises(ValueError, SMIME(client=self.client, api_version="v1").enroll, comments="CHG123")

    def test_unknown_argument(self):
        """Raise an exception for a misspelled argument in every version."""
        for version in ("v1", "v3"):
            smime = SMIME(client=self.client, api_version=version)
            self.assertRaisesRegex(ValueError, "middleName", smime.enroll, middleName="J.")
            self.assertRaisesRegex(ValueError, "revoked", smime.replace, cert_id="34", csr="CSR", revoked=False)

    def test_wrong_id(self):
        """Refuse a string, which is how the ID was stored that older versions used for the same methods."""
        smime = SMIME(client=self.client)
        for cert_id in ("1234", None):
            self.assertRaises(ValueError, smime.collect, cert_id)
            self.assertRaises(ValueError, smime.revoke, cert_id, "Leaked")

    @responses.activate
    def test_collect(self):
        """Send the format as a parameter, and return bytes for the binary one."""
        url = f"{self.cfixt.base_url}/smime/v2/collect"
        for path, cert_format, body in (("12", "pem", "PEM"), ("order/34", "bin", b"\x30\x82\xff")):
            responses.add(
                responses.GET, f"{url}/{path}", body=body, match=[query_param_matcher({"format": cert_format})]
            )
        smime = SMIME(client=self.client)

        self.assertEqual(smime.collect(12, "pem"), "PEM")
        self.assertEqual(smime.collect_by_backend_id("34", "bin"), b"\x30\x82\xff")
        self.assertRaises(ValueError, smime.collect, 12, "docx")
        self.assertRaises(ValueError, SMIME(client=self.client, api_version="v1").collect, 12, "pem")

    @responses.activate
    def test_collect_errors(self):
        """Tell a pending certificate from a revoked one, and both from any other problem."""
        url = f"{self.cfixt.base_url}/smime/v2/collect/order/34"
        for code, error in ((-183, PendingError), (-192, RevokedError), (-16, HTTPError)):
            responses.upsert(responses.GET, url, json={"code": code}, status=400)
            self.assertRaises(error, SMIME(client=self.client).collect_by_backend_id, "34")

        # A proxy does not respond with JSON
        responses.upsert(responses.GET, url, body="<html>Bad Gateway</html>", status=502)
        self.assertRaises(HTTPError, SMIME(client=self.client).collect_by_backend_id, "34")

    @responses.activate
    def test_get_p12(self):
        """Return the contents of the file, and check the encryption type before requesting it."""
        responses.add(responses.POST, f"{self.cfixt.base_url}/smime/v3/keystore/12", body=b"\x30\x82\xff")
        smime = SMIME(client=self.client)

        self.assertEqual(smime.get_p12(12, "secret", "AES256-SHA256"), b"\x30\x82\xff")
        self.assertEqual(
            json.loads(responses.calls[0].request.body), {"passphrase": "secret", "encryptionType": "AES256-SHA256"}
        )
        self.assertRaises(ValueError, smime.get_p12, 12, "secret", "RC4")

    @responses.activate
    def test_reason_code(self):
        """Send the reason code with every way to revoke a certificate, but not to an older version."""
        base = f"{self.cfixt.base_url}/smime"
        smime = SMIME(client=self.client)
        for method, target, path in (
            (smime.revoke, 12, "v3/revoke/12"), (smime.revoke_by_backend_id, "34", "v2/revoke/order/34"),
            (smime.revoke_by_serial, "00AB", "v3/revoke/serial/00AB"), (smime.revoke_by_email, "a@b.c", "v3/revoke"),
        ):
            responses.add(responses.POST, f"{base}/{path}", status=204)
            self.assertEqual(method(target, "Leaked", reason_code=1), {})
            self.assertEqual(json.loads(responses.calls[-1].request.body)["reasonCode"], "1")
            self.assertRaises(ValueError, method, target, "Leaked", reason_code=2)

        older = SMIME(client=self.client, api_version="v1")
        self.assertRaises(ValueError, older.revoke, "34", "Leaked", reason_code=1)
        self.assertRaises(ValueError, older.revoke_by_email, "a@b.c", "Leaked", reason_code=1)
