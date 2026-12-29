"""Define the cert_manager.organization.Organization unit tests."""
# Don't warn about things that happen as that is part of unit testing
# pylint: disable=protected-access
# pylint: disable=no-member

# Link below used when digging into double underscore values in objects
# https://stackoverflow.com/questions/9323749/python-check-if-one-dictionary-is-a-subset-of-another-larger-dictionary
#

import json

import responses
from requests.exceptions import HTTPError
from responses.matchers import query_param_matcher
from testtools import TestCase

from cert_manager import CreationResponseError
from cert_manager.organization import Organization, OrganizationValidation

from .lib.testbase import APITestCase, ClientFixture


class TestOrganization(TestCase):  # pylint: disable=too-few-public-methods
    """Serve as a Base class for all tests of the Organization class."""

    def setUp(self):  # pylint: disable=invalid-name
        """Initialize the class."""
        # Call the inherited setUp method
        super().setUp()

        # Make sure the Client fixture is created and setup
        self.cfixt = self.useFixture(ClientFixture())
        self.client = self.cfixt.client

        self.api_url = f"{self.cfixt.base_url}/organization/v1"

        # Setup a test response one would expect normally
        self.valid_response = [
            {"id": 1234, "name": "Some Organization", "certTypes": [], "departments": [
                {"id": 4321, "name": "Org Unit 1", "certTypes": ["CodeSign", "SMIME", "SSL"]},
                {"id": 4322, "name": "Org Unit 2", "certTypes": ["CodeSign", "SMIME", "SSL"]},
                {"id": 4323, "name": "Org Unit 3", "certTypes": ["CodeSign", "SMIME", "SSL"]},
            ]}]

        # Setup JSON to return in an error
        self.error_response = {"description": "org error"}


class TestInit(TestOrganization):
    """Test the class initializer."""

    @responses.activate
    def test_defaults(self):
        """Parameters should be set correctly inside the class using defaults."""
        # Setup the mocked response
        responses.add(responses.GET, self.api_url, json=self.valid_response, status=200)

        org = Organization(client=self.client)

        # Verify all the query information
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.api_url)

        self.assertEqual(org._orgs, self.valid_response)

    @responses.activate
    def test_param(self):
        """Change the URL if api_version is passed as a parameter."""
        # Set a new version
        version = "v3"
        api_url = f"{self.cfixt.base_url}/organization/{version}"

        # Setup the mocked response
        responses.add(responses.GET, api_url, json=self.valid_response, status=200)

        org = Organization(client=self.client, api_version=version)

        # Verify all the query information
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, api_url)

        self.assertEqual(org._orgs, self.valid_response)

    def test_need_client(self):
        """Raise an exception if called without a client parameter."""
        self.assertRaises(TypeError, Organization)

    @responses.activate
    def test_bad_http(self):
        """Raise an HTTPError exception if organizations cannot be retrieved from the API."""
        # Setup the mocked response
        responses.add(responses.GET, self.api_url, json=self.error_response, status=404)

        self.assertRaises(HTTPError, Organization, client=self.client)

        # Verify all the query information
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.api_url)


class TestAll(TestOrganization):
    """Test the .all method."""

    @responses.activate
    def test_cached(self):
        """Return all the data, but should not query the API twice."""
        # Setup the mocked response
        responses.add(responses.GET, self.api_url, json=self.valid_response, status=200)

        org = Organization(client=self.client)
        data = org.all()

        # Verify all the query information
        # There should only be one call the first time "all" is called in the constructor.
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.api_url)
        self.assertEqual(data, self.valid_response)

    @responses.activate
    def test_forced(self):
        """Return all the data, but should query the API twice."""
        # Setup the mocked response
        responses.add(responses.GET, self.api_url, json=self.valid_response, status=200)

        org = Organization(client=self.client)
        data = org.all(force=True)

        # Verify all the query information
        # There should only be one call the first time "all" is called in the constructor.
        self.assertEqual(len(responses.calls), 2)
        self.assertEqual(responses.calls[0].request.url, self.api_url)
        self.assertEqual(responses.calls[1].request.url, self.api_url)
        self.assertEqual(data, self.valid_response)


class TestFind(TestOrganization):
    """Test the .find method."""

    @responses.activate
    def test_org(self):
        """Return all the data about the specified organization name."""
        # Setup the mocked response
        responses.add(responses.GET, self.api_url, json=self.valid_response, status=200)

        org = Organization(client=self.client)
        data = org.find(org_name="Some Organization")

        # Verify all the query information
        # There should only be one call the first time "all" is called in the constructor.
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.api_url)
        self.assertEqual(data, self.valid_response)

    @responses.activate
    def test_dept(self):
        """Return all the data about the specified department name."""
        # Setup the mocked response
        responses.add(responses.GET, self.api_url, json=self.valid_response, status=200)

        org = Organization(client=self.client)
        data = org.find(dept_name="Org Unit 1")

        # Verify all the query information
        # There should only be one call the first time "all" is called in the constructor.
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.api_url)
        self.assertEqual(data[0], self.valid_response[0]["departments"][0])

    @responses.activate
    def test_org_and_dept(self):
        """Return department data for department under a specific org."""
        # Setup the mocked response
        responses.add(responses.GET, self.api_url, json=self.valid_response, status=200)

        org = Organization(client=self.client)
        data = org.find(org_name="Some Organization", dept_name="Org Unit 1")

        # Verify all the query information
        # There should only be one call the first time "all" is called in the constructor.
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.api_url)
        self.assertEqual(data[0], self.valid_response[0]["departments"][0])

    @responses.activate
    def test_ne_org_and_dept(self):
        """Return an empty list if the org name doesn't exist but the department does."""
        # Setup the mocked response
        responses.add(responses.GET, self.api_url, json=self.valid_response, status=200)

        org = Organization(client=self.client)
        data = org.find(org_name="Nonexistent Organization", dept_name="Org Unit 1")

        # Verify all the query information
        # There should only be one call the first time "all" is called in the constructor.
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.api_url)
        self.assertEqual(data, [])

    @responses.activate
    def test_ne_org(self):
        """Return an empty list if the organization name doesn't exist."""
        # Setup the mocked response
        responses.add(responses.GET, self.api_url, json=self.valid_response, status=200)

        org = Organization(client=self.client)
        data = org.find(org_name="Nonexistent Organization")

        # Verify all the query information
        # There should only be one call the first time "all" is called in the constructor.
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.api_url)
        self.assertEqual(data, [])

    @responses.activate
    def test_ne_dept(self):
        """Return an empty list if the department name doesn't exist."""
        # Setup the mocked response
        responses.add(responses.GET, self.api_url, json=self.valid_response, status=200)

        org = Organization(client=self.client)
        data = org.find(dept_name="Nonexistent Department")

        # Verify all the query information
        # There should only be one call the first time "all" is called in the constructor.
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.api_url)
        self.assertEqual(data, [])

    @responses.activate
    def test_no_params(self):
        """Return the entire list of orgs if no parameters are passed."""
        # Setup the mocked response
        responses.add(responses.GET, self.api_url, json=self.valid_response, status=200)

        org = Organization(client=self.client)
        data = org.find()

        # Verify all the query information
        # There should only be one call the first time "all" is called in the constructor.
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.api_url)
        self.assertEqual(data, self.valid_response)

    @responses.activate
    def test_no_org_depts(self):
        """Do not return an error if the departments field doesn't appear in any orgs."""
        org_data = [
            {"id": 1234, "name": "Some Organization", "certTypes": []},
            {"id": 4321, "name": "Another Organization", "certTypes": []},
            {"id": 9999, "name": "Some Organization", "certTypes": [], "departments": [
                {"id": 8888, "name": "Org Unit 1", "certTypes": ["CodeSign", "SMIME", "SSL"]},
            ]}
        ]
        # Setup the mocked response
        responses.add(responses.GET, self.api_url, json=org_data, status=200)

        org = Organization(client=self.client)
        data = org.find(dept_name="abc123")

        # Verify all the query information
        # There should only be one call the first time "all" is called in the constructor.
        self.assertEqual(len(responses.calls), 1)
        self.assertEqual(responses.calls[0].request.url, self.api_url)
        self.assertEqual(data, [])


class TestChanges(TestOrganization):
    """Test the methods that change organizations."""

    def setUp(self):
        """Mock a server with one organization."""
        super().setUp()

        with responses.RequestsMock() as mock:
            mock.add(responses.GET, self.api_url, json=self.valid_response)
            self.org = Organization(client=self.client)

    @responses.activate
    def test_create(self):
        """Return the ID, and include the new organization in the ones that are returned after that."""
        responses.add(responses.POST, self.api_url, status=201, headers={"Location": f"{self.api_url}/5"})
        responses.add(responses.GET, self.api_url, json=[{"id": 5, "name": "New"}])

        self.assertEqual(self.org.find("New"), [])
        self.assertEqual(self.org.create("New", "Street 1", "US", {}, city="Boston"), {"id": 5})
        self.assertEqual(json.loads(responses.calls[0].request.body), {
            "name": "New", "address1": "Street 1", "country": "US", "clientCertificate": {}, "city": "Boston",
        })
        self.assertEqual(self.org.find("New"), [{"id": 5, "name": "New"}])

    @responses.activate
    def test_create_errors(self):
        """Raise an exception that explains the problem."""
        args = ("New", "Street 1", "US", {})
        responses.add(responses.POST, self.api_url, json={"description": "Name is taken"}, status=400)
        responses.add(responses.POST, self.api_url, status=403)
        responses.add(responses.POST, self.api_url, status=201)

        self.assertRaisesRegex(ValueError, "Name is taken", self.org.create, *args)
        self.assertRaises(HTTPError, self.org.create, *args)
        self.assertRaises(CreationResponseError, self.org.create, *args)

    @responses.activate
    def test_update_and_delete(self):
        """Request the organizations again after a change."""
        responses.add(responses.PUT, f"{self.api_url}/1234", json={"id": 1234, "city": "Boston"})
        responses.add(responses.DELETE, f"{self.api_url}/1234", status=200)
        responses.add(responses.GET, self.api_url, json=[{"id": 1234, "name": "Changed"}])

        self.assertEqual(self.org.update(1234, city="Boston"), {"id": 1234, "city": "Boston"})
        self.assertEqual(len(self.org.find("Changed")), 1)
        self.assertTrue(self.org.delete(1234))
        self.org.all()
        self.assertEqual([call.request.method for call in responses.calls], ["PUT", "GET", "DELETE", "GET"])


class TestValidation(APITestCase):
    """Test the OrganizationValidation class."""

    def setUp(self):
        """Initialize the class."""
        super().setUp()

        self.validation = OrganizationValidation(client=self.client)
        self.url = f"{self.base_url}/organization/v2/5/validations"
        self.details = {
            "generalDetails": {"legalName": "Smith & Sons", "address1": "Street 1", "address2": None, "country": "US"},
            "qwacPsd2Details": {"roles": ["PSP_AS", "PSP_PI"]},
        }
        self.params = {
            "organizationDetails.generalDetails.legalName": "Smith & Sons",
            "organizationDetails.generalDetails.address1": "Street 1",
            "organizationDetails.generalDetails.country": "US",
            "organizationDetails.qwacPsd2Details.roles": ["PSP_AS", "PSP_PI"],
        }

    @responses.activate
    def test_submit(self):
        """Send every value as a parameter that is named after its path, and return the ID."""
        params = {"validationLevel": "OV_SSL", "backendId": 1, "alternative": "false", **self.params}
        responses.add(
            responses.POST, f"{self.url}/submit", status=201, headers={"Location": f"{self.url}/12"},
            match=[query_param_matcher(params)],
        )

        self.assertEqual(self.validation.submit(5, "OV_SSL", 1, self.details, alternative=False), {"id": 12})
        self.assertIsNone(responses.calls[0].request.body)

    @responses.activate
    def test_resubmit(self):
        """Send the same details for a validation that exists."""
        responses.add(
            responses.PUT, f"{self.url}/12/revalidate", json={"id": 12}, match=[query_param_matcher(self.params)]
        )

        self.assertEqual(self.validation.resubmit(5, 12, self.details), {"id": 12})

    @responses.activate
    def test_errors(self):
        """Raise a ValueError with the explanation for a bad request."""
        responses.add(responses.POST, f"{self.url}/submit", json={"description": "Already exists"}, status=400)

        self.assertRaisesRegex(ValueError, "Already exists", self.validation.submit, 5, "OV_SSL", 1, self.details)
