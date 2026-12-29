"""Define the unit tests for lists that are read by page, which is how newer versions of the API return them."""

import responses
from responses import matchers
from testtools import TestCase

from cert_manager import SMIME, SSL, Admin, Domain, DomainControlValidation, Person

from .lib.testbase import ClientFixture

# The version of each API that lists results by page, the path of the list, and the method that returns it
LISTS = (
    (Admin, "v2", "admin/v2", "all"),
    (Admin, "v2", "admin/v2", "find"),
    (Domain, "v2", "domain/v2", "all"),
    (Domain, "v2", "domain/v2", "find"),
    (DomainControlValidation, "v3", "dcv/v3/validation", "search"),
    (Person, "v3", "person/v3", "list"),
    (SMIME, "v3", "smime/v3", "list"),
    (SSL, "v3", "ssl/v3", "list"),
)


class TestPaging(TestCase):
    """Test every class that has a list which is read by page."""

    def setUp(self):  # noqa: N802
        """Initialize the class."""
        super().setUp()

        self.cfixt = self.useFixture(ClientFixture())
        self.client = self.cfixt.client

    def add_pages(self, path, *counts, **params):
        """Mock a server that refuses any other parameters and has the provided number of results on each page."""
        for page, count in enumerate(counts):
            responses.add(
                responses.GET, f"{self.cfixt.base_url}/{path}", json=[{"id": f"{page}-{num}"} for num in range(count)],
                match=[matchers.query_param_matcher({"size": 200, "page": page, **params})],
            )

    def add_admins(self):
        """Mock the list that is requested when an Admin object is created."""
        for version in ("v1", "v2"):
            responses.add(responses.GET, f"{self.cfixt.base_url}/admin/{version}", json=[])

    @responses.activate
    def test_every_result(self):
        """Return each result once, rather than only the first page or the same page forever."""
        for cls, version, path, method in LISTS:
            responses.reset()
            self.add_pages(path, 200, 200, 7)
            results = [result["id"] for result in getattr(cls(client=self.client, api_version=version), method)()]

            self.assertEqual(len(results), 407, cls.__name__)
            self.assertEqual(len(set(results)), 407, cls.__name__)

    @responses.activate
    def test_filter(self):
        """Send each expression as a parameter of its own."""
        filters = ["status=Issued", "expires>30d"]
        self.add_pages("ssl/v3", 1, filter=filters, sort="expires,asc")
        certs = SSL(client=self.client, api_version="v3").list(filter=filters, sort="expires,asc")

        self.assertEqual(len(list(certs)), 1)
        self.assertIn("filter=status%3DIssued&filter=expires%3E30d", responses.calls[0].request.url)

    @responses.activate
    def test_other_parameters(self):
        """Accept the parameters that only some of the lists have."""
        self.add_pages("domain/v2", 1, orgId=5)
        self.add_pages("smime/v3", 1, email="a@example.com")

        self.assertEqual(len(Domain(client=self.client, api_version="v2").find(orgId=5)), 1)
        self.assertEqual(len(list(SMIME(client=self.client, api_version="v3").list(email="a@example.com"))), 1)

    @responses.activate
    def test_unknown_parameters(self):
        """Raise an exception immediately instead of letting the API ignore a parameter and return everything."""
        self.add_admins()
        for cls, version, _, method in LISTS:
            if method == "all":
                continue
            endpoint = cls(client=self.client, api_version=version)
            for param in ("status", "position"):
                self.assertRaisesRegex(ValueError, param, getattr(endpoint, method), **{param: "1"})

        self.assertRaises(ValueError, SSL(client=self.client, api_version="v3").count, status="Issued")
        self.assertRaises(ValueError, Domain(client=self.client, api_version="v2").count, name="example.com")

    @responses.activate
    def test_older_versions(self):
        """Raise an exception for the new parameters if the version does not have them."""
        self.add_admins()
        for cls, version, _, method in LISTS:
            if method == "all":
                continue
            for param in ("filter", "page", "sort"):
                error = f"{param} requires {cls.__name__}.*{version}"
                older = cls(client=self.client, api_version="v1")
                self.assertRaisesRegex(ValueError, error, getattr(older, method), **{param: "1"})

        self.assertRaises(ValueError, SSL(client=self.client, api_version="v1").count, filter="status=Issued")
        self.assertRaises(ValueError, Domain(client=self.client, api_version="v1").count, filter="name=example.com")

    @responses.activate
    def test_count(self):
        """Return the total from the header in the same form as older versions."""
        for path in ("domain/v2", "ssl/v3"):
            responses.add(
                responses.GET, f"{self.cfixt.base_url}/{path}", json=[{}], headers={"X-Total-Count": "407"},
                match=[matchers.query_param_matcher({"size": 1, "filter": "status=ACTIVE"})],
            )

        self.assertEqual(Domain(client=self.client, api_version="v2").count(filter="status=ACTIVE"), {"count": 407})
        self.assertEqual(SSL(client=self.client, api_version="v3").count(filter="status=ACTIVE"), 407)
