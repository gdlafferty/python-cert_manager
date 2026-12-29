"""Define the cert_manager.report.Report unit tests."""
# Don't warn about things that happen as that is part of unit testing
# pylint: disable=protected-access
# pylint: disable=no-member

import json
import tempfile
from pathlib import Path
from unittest import mock

import responses
from requests.exceptions import HTTPError
from testtools import TestCase

from cert_manager.report import Report

from .lib.testbase import APITestCase, ClientFixture


# pylint: disable=too-few-public-methods
# pylint: disable=too-many-instance-attributes
class TestReport(TestCase):
    """Serve as a Base class for all tests of the Report class."""

    def setUp(self):  # pylint: disable=invalid-name
        """Initialize the class."""
        # Call the inherited setUp method
        super().setUp()

        # Make sure the Client fixture is created and setup
        self.cfixt = self.useFixture(ClientFixture())
        self.client = self.cfixt.client

        self.api_url = f"{self.cfixt.base_url}/report/v1"

        # Setup a test response one would expect normally
        self.valid_activity_report_response = {
            "statusCode": 0,
            "reports": [
                {
                    "id": 100500,
                    "action": {
                        "id": 42,
                        "actionName": "admin: login success"
                    },
                    "admin": {
                        "login": "admin",
                        "fullName": "MRAO admin",
                        "email": "admin@somecompany.com"
                    },
                    "accessMethod": "UI access",
                    "date": "2022-03-11T00:00:00.000+02:00",
                    "address": "37.214.176.150"
                }
            ]
        }

        self.valid_ssl_cert_report_response = {
            "statusCode": 0,
            "reports": [
                {
                    "id": 42,
                    "type": "Extended Wildcard Premium Customized",
                    "typeId": 1046,
                    "orgId": 51,
                    "commonName": "gov.bb",
                    "subjAltNames": "dNSName=www.gov.bb",
                    "status": "Requested",
                    "requester": "admin@somecompany.com",
                    "organizationName": "Office of Strategic Influence",
                    "serverType": "OTHER",
                    "requestedVia": "API",
                    "term": 365,
                    "comments": "Enrolled by urgent request",
                    "requested": "2019-01-02T00:00:00.000+02:00",
                    "serialNumber": "",
                    "city": "Bridgetown",
                    "state": "St. Michael",
                    "country": "BB",
                    "publicKeyAlg": "RSA",
                    "publicKeySize": "2048",
                    "publicKeyType": "RSA - 2048",
                    "customFields": [
                        {
                            "name": "Priority",
                            "value": "Medium"
                        }
                    ]
                }
            ]
        }

        self.valid_client_cert_report_response = {
            "statusCode": 0,
            "reports": [
                {
                    "id": 42,
                    "person": {
                        "name": "MRAO admin",
                        "email": "admin@somecompany.com",
                        "guid": "b89499c0-6329-359e-8a9f-1a42a7afa0c3"
                    },
                    "organization": {
                        "name": "Office of Strategic Influence",
                        "address1": "8780 Elvis Alive Drive",
                        "address2": "Las Vegas, NV 89166, USA",
                        "address3": ""
                    },
                    "subject": "MRAO admin<admin@somecompany.com>",
                    "email": "admin@somecompany.com",
                    "orderNumber": 100500,
                    "backendCertId": "100500",
                    "enrolled": "2021-03-12T00:00:00.000+02:00",
                    "expire": "2022-03-12T00:00:00.000+02:00",
                    "enrollType": "Self Enroll"
                }
            ]
        }

        self.valid_device_cert_report_response = {
            "statusCode": 0,
            "reports": [
                {
                    "id": 439,
                    "commonName": "34356576543tnl54hgnu49u90g",
                    "organization": {
                        "name": "org4Test",
                        "address1": "Deribasovskaya 1",
                        "address2": "Street 2",
                        "address3": "Street 3"
                    },
                    "deviceCertStatus": "Issued",
                    "subject": "C=UA,ST=Odessa,L=Odessa,O=Test,OU=Test,CN=Test,E=test@test.test",
                    "email": "Someone@nobody.comodo.od.ua",
                    "city": "",
                    "state": "",
                    "country": "",
                    "orderNumber": 100500,
                    "backendCertId": "100500",
                    "serialNumber": "",
                    "certTypeName": "Device cert SASP -1986260034",
                    "expire": "2023-01-21T20:55:18.572+02:00",
                    "enrollType": "API",
                    "keyAlgorithm": "RSA",
                    "keySize": 2048,
                    "keyType": "RSA - 2048",
                    "signatureAlgorithm": ""
                }
            ]
        }

        self.valid_domain_response = {
            "statusCode": 0,
            "reports": [
                {
                    "id": 42,
                    "name": "gov.bb",
                    "status": "ACTIVE",
                    "requested": "2019-01-02T00:00:00.000+02:00",
                    "dcvStatus": "Validated",
                    "stickyUntil": "2019-01-03T00:00:00.000+02:00"
                }
            ]
        }

        # Setup JSON to return in an error
        self.error_response = {"description": "report error"}


class TestInit(TestReport):
    """Test the class initializer."""

    @responses.activate
    def test_param(self):
        """Change the URL if api_version is passed as a parameter."""
        # Set a new version
        version = "v3"
        api_url = f"{self.cfixt.base_url}/report/{version}/activity"

        # Setup the mocked response
        responses.add(responses.POST, api_url, json=self.valid_activity_report_response, status=200)

        report = Report(client=self.client, api_version=version)
        data = report.get("activity")
        # Verify all the query information
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, api_url)

        self.assertEqual(data, self.valid_activity_report_response)

    def test_need_client(self):
        """Raise an exception if called without a client parameter."""
        self.assertRaises(TypeError, Report)


class TestGet(TestReport):
    """Test the .get method."""

    @responses.activate
    def test_need_report_name(self):
        """Raise an exception without an report_name parameter."""
        report = Report(client=self.client, api_version="v1")
        self.assertRaises(TypeError, report.get)

    @responses.activate
    def test_bad_http(self):
        """Raise an HTTPError exception, if reports cannot be retrieved from the API."""
        # Setup the mocked response
        api_url = f"{self.api_url}/ssl-cert"

        responses.add(responses.POST, api_url, json=self.error_response, status=400)

        report = Report(client=self.client, api_version="v1")
        report_args = {
            "report_name": "ssl-cert"
        }
        self.assertRaises(ValueError, report.get, **report_args)

        # Verify all the query information
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, api_url)

    @responses.activate
    def test_report_parm_ssl_cert(self):
        """Return data for the chosen report."""
        api_url = f"{self.api_url}/ssl-certificates"

        # Setup the mocked response
        responses.add(responses.POST, api_url, json=self.valid_ssl_cert_report_response, status=200)

        report = Report(client=self.client, api_version="v1")

        data = report.get("ssl-certificates")

        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, api_url)
        self.assertEqual(data, self.valid_ssl_cert_report_response)

    @responses.activate
    def test_report_parm_ssl_cert_filter(self):
        """Return data for chosen report with organization filter."""
        api_url = f"{self.api_url}/ssl-certificates"
        organization_array = ['51', '52']
        filter_data = {"organizationIds": organization_array}

        # Setup the mocked response
        responses.add(
            responses.POST,
            api_url,
            json=self.valid_ssl_cert_report_response,
            match=[responses.matchers.json_params_matcher(filter_data)],
            status=200
        )

        report = Report(client=self.client, api_version="v1")
        # run test using keyword parameters
        data = report.get("ssl-certificates", organizationIds=organization_array)

        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, api_url)
        self.assertEqual(data, self.valid_ssl_cert_report_response)
        self.assertEqual(json.loads(responses.calls[0].request.body.decode('utf-8')), filter_data)


class TestGetSSLCert(TestReport):
    """Test the .get_ssl_certs method."""

    @responses.activate
    def test_report_ssl_cert(self):
        """Return data for the SSL Cert report."""
        api_url = f"{self.api_url}/ssl-certificates"

        # Setup the mocked response
        responses.add(responses.POST, api_url, json=self.valid_ssl_cert_report_response, status=200)

        report = Report(client=self.client, api_version="v1")
        data = report.get_ssl_certs()

        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, api_url)
        self.assertEqual(data, self.valid_ssl_cert_report_response)

    @responses.activate
    def test_report_ssl_cert_filter(self):
        """Return data for the SSL Cert report."""
        api_url = f"{self.api_url}/ssl-certificates"
        organization_array = ['51', '52']
        filter_data = {"organizationIds": organization_array}

        # Setup the mocked response
        responses.add(
            responses.POST,
            api_url,
            json=self.valid_ssl_cert_report_response,
            match=[responses.matchers.json_params_matcher(filter_data)],
            status=200
        )

        report = Report(client=self.client, api_version="v1")
        data = report.get_ssl_certs(**filter_data)

        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, api_url)
        self.assertEqual(data, self.valid_ssl_cert_report_response)
        self.assertEqual(json.loads(responses.calls[0].request.body.decode('utf-8')), filter_data)


class TestGetActivity(TestReport):
    """Test the .get_activity method."""

    @responses.activate
    def test_report_activity(self):
        """Return data for the Activity report."""
        api_url = f"{self.api_url}/activity"

        # Setup the mocked response
        responses.add(responses.POST, api_url, json=self.valid_activity_report_response, status=200)

        report = Report(client=self.client, api_version="v1")
        data = report.get_activity()

        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, api_url)
        self.assertEqual(data, self.valid_activity_report_response)

    @responses.activate
    def test_report_activity_filter(self):
        """Return data for the Activity report with search filter."""
        api_url = f"{self.api_url}/activity"
        filter_data = {"from": "2022-03-07T00:00:00.000Z", "to": "2022-03-16T00:00:00.000Z"}

        # Setup the mocked response
        responses.add(
            responses.POST,
            api_url,
            json=self.valid_activity_report_response,
            match=[responses.matchers.json_params_matcher(filter_data)],
            status=200
        )

        report = Report(client=self.client, api_version="v1")
        data = report.get_activity(**filter_data)

        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, api_url)
        self.assertEqual(data, self.valid_activity_report_response)
        self.assertEqual(json.loads(responses.calls[0].request.body.decode('utf-8')), filter_data)


class TestGetDomains(TestReport):
    """Test the .get_domains method."""

    @responses.activate
    def test_report_domains(self):
        """Return data for the Domains report."""
        api_url = f"{self.api_url}/domains"

        # Setup the mocked response
        responses.add(responses.POST, api_url, json=self.valid_domain_response, status=200)

        report = Report(client=self.client, api_version="v1")
        data = report.get_domains()

        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, api_url)
        self.assertEqual(data, self.valid_domain_response)


class TestGetClientCert(TestReport):
    """Test the .get_client_certs method."""

    @responses.activate
    def test_report_client_certs_filter(self):
        """Return data for the Client Certs report with search filter."""
        api_url = f"{self.api_url}/client-certificates"
        filter_data = {
            "from": "2022-03-07T00:00:00.000Z",
            "to": "2022-03-16T00:00:00.000Z",
            "certificateDateAttribute": 3
        }

        # Setup the mocked response
        responses.add(
            responses.POST,
            api_url,
            json=self.valid_client_cert_report_response,
            match=[responses.matchers.json_params_matcher(filter_data)],
            status=200
        )

        report = Report(client=self.client, api_version="v1")
        # test this using keyword format
        data = report.get_client_certs(**filter_data)

        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, api_url)
        self.assertEqual(data, self.valid_client_cert_report_response)
        self.assertEqual(json.loads(responses.calls[0].request.body.decode('utf-8')), filter_data)


class TestGetDeviceCert(TestReport):
    """Test the .get_device_certs method."""

    @responses.activate
    def test_report_device_certs_filter(self):
        """Return data for the Device Certs report with search filter."""
        api_url = f"{self.api_url}/device-certificates"
        filter_data = {"certificateStatus": 2}

        # Setup the mocked response
        responses.add(
            responses.POST,
            api_url,
            json=self.valid_device_cert_report_response,
            match=[responses.matchers.json_params_matcher(filter_data)],
            status=200
        )

        report = Report(client=self.client, api_version="v1")
        # test passing using keyword format
        data = report.get_device_certs(certificateStatus=2)

        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, api_url)
        self.assertEqual(data, self.valid_device_cert_report_response)
        self.assertEqual(json.loads(responses.calls[0].request.body.decode('utf-8')), filter_data)


class TestStream(APITestCase):
    """Test the reports that are returned as CSV."""

    def setUp(self):
        """Initialize the class."""
        super().setUp()

        self.report = Report(client=self.client)
        self.url = f"{self.base_url}/report/v2/stream"

    def add_report(self, body, content_type="text/csv"):
        """Mock the response for a report."""
        responses.upsert(responses.POST, self.url, body=body, content_type=content_type)

    @responses.activate
    def test_rows(self):
        """Return a dictionary for each row, and send the filters that were provided."""
        self.add_report("ID,Common Name\r\n12,a.com\r\n13,b.com\r\n")
        rows = self.report.get_ssl_certs(dates={"type": "LAST", "days": 30}, orgs=[5])
        # This is not when the first row is requested, so that an error is not raised in an unexpected place
        self.assertEqual(len(responses.calls), 1)

        self.assertEqual(list(rows), [{"ID": "12", "Common Name": "a.com"}, {"ID": "13", "Common Name": "b.com"}])
        self.assertEqual(self.sent(), {"type": "SSL_CERTS", "dates": {"type": "LAST", "days": 30}, "orgs": [5]})
        self.assertIn("text/csv", responses.calls[0].request.headers["Accept"])

    @responses.activate
    def test_any_chunk_size(self):
        """Return the same rows wherever the response is split, including within a character or a quoted value."""
        text = 'Name,Comments\r\n"Müller, 日本 😀","a ""b""\r\nc\nd\u2028e"\r\nlast,no line end'
        expected = [
            {"Name": "Müller, 日本 😀", "Comments": 'a "b"\r\nc\nd\u2028e'},
            {"Name": "last", "Comments": "no line end"},
        ]
        self.add_report(text.encode())
        for size in (1, 2, 3, 5, 7, 64, 1024):
            with mock.patch.object(Report, "CHUNK_SIZE", size):
                self.assertEqual(list(self.report.get("ADMINS")), expected, size)

    @responses.activate
    def test_encoding(self):
        """Use UTF-8 unless the response says otherwise, and do not make a byte order mark part of the first column."""
        for body, content_type in (
            ("Name\r\nMüller\r\n".encode(), "text/csv"),
            ("Name\r\nMüller\r\n".encode("utf-8-sig"), "text/csv"),
            ("Name\r\nMüller\r\n".encode("utf-8-sig"), "text/csv;charset=UTF-8"),
            ("Name\r\nMüller\r\n".encode("iso-8859-1"), "text/csv; charset=ISO-8859-1"),
        ):
            self.add_report(body, content_type)
            self.assertEqual(list(self.report.get("ADMINS")), [{"Name": "Müller"}], content_type)

    @responses.activate
    def test_empty(self):
        """Return no rows if there are only column names, or not even those."""
        for body in ("", "ID,Name\r\n"):
            self.add_report(body)
            self.assertEqual(list(self.report.get("ADMINS")), [])

    def test_bad_arguments(self):
        """Raise an exception immediately instead of returning a report that was not asked for."""
        self.assertRaisesRegex(ValueError, "SSL_CERTS", self.report.get, "ssl-certificates")
        self.assertRaisesRegex(ValueError, "organizationIds", self.report.get_ssl_certs, organizationIds=[5])
        self.assertRaisesRegex(ValueError, "orgs", self.report.get_activity, orgs=[5])

    @responses.activate
    def test_errors(self):
        """Raise a ValueError with the explanation for a bad request, and an HTTPError for anything else."""
        responses.add(responses.POST, self.url, json={"description": "Bad dates"}, status=400)
        responses.add(responses.POST, self.url, json={"code": -53}, status=429)

        self.assertRaisesRegex(ValueError, "Bad dates", self.report.get, "ADMINS")
        self.assertRaises(HTTPError, self.report.get, "ADMINS")

    @responses.activate
    def test_download(self):
        """Save exactly what the API returned, and keep a file that exists if there is an error."""
        body = "\ufeffName\r\nMüller\r\n".encode()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "report.csv")
            self.add_report(body)
            self.report.download("DOMAINS", path, orgs=[5])
            self.assertEqual(path.read_bytes(), body)
            self.assertEqual(self.sent(), {"type": "DOMAINS", "orgs": [5]})

            responses.upsert(responses.POST, self.url, status=500)
            self.assertRaises(HTTPError, self.report.download, "DOMAINS", path)
            self.assertEqual(path.read_bytes(), body)

    @responses.activate
    def test_newer_reports(self):
        """Use the documented version for a report that an older one does not have."""
        self.add_report("ID\r\n12\r\n")

        self.assertEqual(list(Report(client=self.client, api_version="v1").get_admins()), [{"ID": "12"}])
