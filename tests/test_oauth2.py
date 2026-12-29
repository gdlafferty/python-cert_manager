"""Define the unit tests for OAuth2 token handling and request settings in cert_manager.client.Client."""

from unittest import mock

import requests
import responses
from requests.exceptions import HTTPError
from testtools import TestCase

from cert_manager.client import DEFAULT_TIMEOUT, Client

AUTH_URL = "https://auth.sso.sectigo.com/auth/realms/apiclients/protocol/openid-connect/token"
API_URL = "https://admin.enterprise.sectigo.com/api/ssl/v3"


class TestOAuth2(TestCase):
    """Test the lifetime of OAuth2 tokens."""

    def setUp(self):  # noqa: N802
        """Control the clock and mock the authentication server."""
        super().setUp()

        self.now = 1000.0
        patcher = mock.patch("cert_manager.client.time.monotonic", side_effect=lambda: self.now)
        patcher.start()
        self.addCleanup(patcher.stop)

        self.mock = responses.RequestsMock(assert_all_requests_are_fired=False)
        self.mock.start()
        self.addCleanup(self.mock.stop)
        self.addCleanup(self.mock.reset)
        for token in ("first", "second"):
            self.mock.add(responses.POST, AUTH_URL, json={"access_token": token, "expires_in": 300})
        self.mock.add(responses.GET, API_URL, json=[])

    def auth_calls(self):
        """Return only the requests made to the authentication server."""
        return [call.request for call in self.mock.calls if call.request.url == AUTH_URL]

    def test_token_reused_while_valid(self):
        """Use one token for every request while it is still valid."""
        client = Client(client_id="id", client_secret="secret")
        self.now += 269
        client.get(API_URL)

        self.assertEqual(len(self.auth_calls()), 1)
        self.assertEqual(self.mock.calls[-1].request.headers["Authorization"], "Bearer first")

    def test_token_replaced_before_expiry(self):
        """Request a new token shortly before the old one expires, without sending the old one along."""
        client = Client(client_id="id", client_secret="secret")
        self.now += 271
        client.get(API_URL)
        client.get(API_URL)

        self.assertEqual(len(self.auth_calls()), 2)
        self.assertNotIn("Authorization", self.auth_calls()[1].headers)
        self.assertEqual(self.mock.calls[-1].request.headers["Authorization"], "Bearer second")
        self.assertEqual(client.headers["Authorization"], "Bearer second")

    def test_rejected_credentials(self):
        """Raise an HTTPError, not a KeyError, if the credentials are rejected."""
        self.mock.reset()
        self.mock.add(responses.POST, AUTH_URL, status=401, json={"error": "invalid_client"})

        self.assertRaises(HTTPError, Client, client_id="id", client_secret="wrong")

    def test_session_and_headers_kept(self):
        """Use the session that was provided for both authentication and requests, and keep the default headers."""
        session = requests.Session()
        session.verify = "/path/to/ca.pem"
        session.trust_env = False  # REQUESTS_CA_BUNDLE would take precedence over verify
        with mock.patch.object(session, "send", wraps=session.send) as send:
            client = Client(client_id="id", client_secret="secret", session=session)
            client.get(API_URL)

        self.assertIs(client.session, session)
        self.assertEqual([call.kwargs["verify"] for call in send.call_args_list], ["/path/to/ca.pem"] * 2)
        self.assertEqual(self.mock.calls[-1].request.headers["User-Agent"], client.user_agent)

    def test_other_auth_never_requests_token(self):
        """Do not contact the authentication server when using a username and password."""
        client = Client(login_uri="uri", username="user", password="pass")
        self.now += 10000
        client.get(API_URL)

        self.assertEqual(self.auth_calls(), [])


class TestTimeout(TestCase):
    """Test that every request has a timeout."""

    def check(self, expected, **kwargs):
        """Verify the timeout used by each of the methods."""
        client = Client(login_uri="uri", username="user", password="pass", **kwargs)
        for method in ("head", "get", "post", "put", "delete"):
            with mock.patch.object(client.session, method) as request:
                getattr(client, method)(API_URL)
            self.assertEqual(request.call_args.kwargs["timeout"], expected)

    def test_default(self):
        """Use the default timeout."""
        self.check(DEFAULT_TIMEOUT)

    def test_custom(self):
        """Use the timeout that was provided."""
        self.check(5, timeout=5)
