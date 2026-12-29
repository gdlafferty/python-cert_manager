"""Define the cert_manager._endpoint.Endpoint base class."""

import logging
import re
from contextlib import contextmanager
from urllib.parse import quote

from requests.exceptions import HTTPError

from ._helpers import CreationResponseError, paginate, reject_unknown

LOGGER = logging.getLogger(__name__)


class Endpoint:
    """Act as a superclass for all Sectigo Cert Manager APIs endpoints."""

    MAX_PAGE_SIZE = 200
    # The version of the API that changed how this endpoint lists results, if there is one. That version is read by
    # page instead of position, returns 20 results unless asked for more, and replaced the parameter for each field
    # with a single one that accepts expressions.
    PAGED_VERSION = None
    # The parameters which that version accepts when listing results
    PAGED_PARAMS = frozenset({"filter", "page", "size", "sort"})

    def __init__(self, client, endpoint, api_version="v1"):
        """Initialize the class.

        Args:
            client: An instantiated cert_manager.Client object
            endpoint: The API endpoint you are accessing (for example: "/ssl")
            api_version: The API version to use; the default is "v1"
        """
        self._client = client
        self._service = endpoint
        self._api_version = api_version
        self._api_url = self.create_api_url(client.base_url, endpoint, self._api_version)
        self._expected_code = 201
        self._capture_err_code = 400

    @property
    def api_version(self):
        """Return the internal _api_version value."""
        return self._api_version

    @property
    def api_url(self):
        """Return the internal _api_url value."""
        return self._api_url

    @staticmethod
    def create_api_url(base_url, service, version):
        """Build the entire Certificate Manager API URL for the service and version.

        Args:
            base_url: The base URL you have
                i.e. for https://hard.cert-manager.com/api/ssl/v1/ the base URL would be https://hard.cert-manager.com/api
            service: The API service to use
                i.e. for https://hard.cert-manager.com/api/ssl/v1/ the service would be /ssl
            version: The API version to use
                i.e. for https://hard.cert-manager.com/api/ssl/v1/ the version would be /v1
        Returns:
            The full URL
        """
        url = base_url.rstrip("/")
        url += "/" + service.strip("/")
        url += "/" + version.strip("/")
        LOGGER.debug("URL created: %s", url)

        return url

    def _url(self, *args):
        """Build the endpoint URL based on the API URL inside this object.

        Args:
            args: A list of suffixes of the URL you wish to create
                i.e. for https://hard.cert-manager.com/api/ssl/v1/types the suffix would be /types

        Returns:
            The full URL
        """
        url = self._api_url.rstrip("/")
        for suffix in args:
            url += "/" + suffix.strip("/")
        LOGGER.debug("URL created: %s", url)

        return url

    def _version_url(self, version, *args):
        """Build a URL for a specific version of the API, regardless of the version this object was created for.

        Args:
            version: The API version to use
            args: A list of suffixes of the URL you wish to create. Any special characters in these are escaped

        Returns:
            The full URL
        """
        url = self.create_api_url(self._client.base_url, self._service, version)

        return "/".join([url, *(quote(str(arg), safe="") for arg in args)])

    @contextmanager
    def _explain_errors(self):
        """Raise a ValueError with the explanation from the API if it considers a request to be invalid."""
        try:
            yield
        except HTTPError as exc:
            if exc.response.status_code != self._capture_err_code:
                raise
            try:
                description = exc.response.json()["description"]
            except (KeyError, ValueError):
                raise exc from None
            raise ValueError(description) from exc

    def _created_id(self, result, error=CreationResponseError):
        """Return the ID of something that was just created, which is at the end of its URL.

        Args:
            result: The requests.Response object
            error: The type of exception to raise if there is no ID

        Returns:
            A dictionary containing the ID
        """
        # for status >= 400, HTTPError is raised
        if result.status_code != self._expected_code:
            raise error(f"Unexpected HTTP status {result.status_code}")
        if "Location" not in result.headers:
            raise error("Response does not include a Location header")

        match = re.search(r"/([0-9]+)$", result.headers["Location"])
        if not match:
            raise error(f"Did not find an ID in Response Location URL: {result.headers['Location']}")

        return {"id": int(match[1])}

    @property
    def _is_paged(self):
        """Return True if this object was created for the version of the API that lists results by page."""
        return self._api_version == self.PAGED_VERSION

    def _list(self, url, **kwargs):
        """Return an iterator over every result of a list.

        Args:
            url: The URL of the list
            kwargs: The parameters to pass to the API
        """
        self._check_list_params(kwargs)
        if self._is_paged:
            return self._list_by_page(url, **kwargs)
        return self._list_by_position(url, **kwargs)

    def _find(self, url, **kwargs):
        """Return the results of a list for which older versions of the API are only sent a single request.

        Args:
            url: The URL of the list
            kwargs: The parameters to pass to the API
        """
        self._check_list_params(kwargs)
        if self._is_paged:
            return list(self._list_by_page(url, **kwargs))
        return self._client.get(url, params=kwargs).json()

    @paginate
    def _list_by_position(self, url, **kwargs):
        """Return one set of results, starting at *position*."""
        return self._client.get(url, params=kwargs).json()

    def _list_by_page(self, url, **kwargs):
        """Return an iterator over every result of a list, starting at *page*."""
        # Check this here rather than in the generator, which would not raise until the first result is requested
        size = kwargs.pop("size", self.MAX_PAGE_SIZE)
        self._check_size(size)

        return self._read_pages(url, size=size, page=kwargs.pop("page", 0), **kwargs)

    def _check_size(self, size):
        """Raise a ValueError if the API does not support a page size.

        If it returned less than that, the first page would look like the last one.
        """
        if not 1 <= size <= self.MAX_PAGE_SIZE:
            raise ValueError(f"Sectigo limit: size must be between 1 and {self.MAX_PAGE_SIZE}")

    def _read_pages(self, url, size, page, **kwargs):
        """Yield every result, starting at *page*."""
        while True:
            results = self._client.get(url, params={**kwargs, "size": size, "page": page}).json()
            yield from results
            if len(results) < size:
                return
            page += 1

    def _count_by_page(self, url, **kwargs):
        """Return the number of results in a list that is read by page."""
        # Only GET is documented, so ask for as little as possible
        result = self._client.get(url, params={**kwargs, "size": 1})

        return int(result.headers["X-Total-Count"])

    def _check_list_params(self, params):
        """Raise a ValueError for any parameter that a list does not have in the version of the API in use."""
        if self._is_paged:
            self._check_page_params(params, self.PAGED_PARAMS)
            return

        newer = sorted({"filter", "page", "sort"} & set(params))
        if newer and self.PAGED_VERSION:
            raise ValueError(
                f"{', '.join(newer)} requires {type(self).__name__}(client, api_version='{self.PAGED_VERSION}')"
            )

    @staticmethod
    def _check_page_params(params, valid):
        """Raise a ValueError for any parameter that a list which is read by page does not have."""
        hint = "  Use an expression to filter by a field: filter='name=value' or filter=['name=value', 'other?value']."
        reject_unknown(params, valid, hint)
