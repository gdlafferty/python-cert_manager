"""Define the cert_manager.report.Report class."""

import codecs
import csv
import logging

from ._endpoint import Endpoint
from ._helpers import reject_unknown

LOGGER = logging.getLogger(__name__)


class Report(Endpoint):
    """Query the Sectigo Cert Manager REST API for Report data.

    Sectigo only documents "v2" of this API, which has a single request that returns any type of report as CSV. It does
    not document the names of the columns. "v1" returned JSON, and had other names for the filters. That version is only
    used by *get*, *get_ssl_certs*, *get_client_certs*, *get_device_certs*, *get_activity*, and *get_domains*. All
    others always use "v2".

    Every method accepts *dates*, which selects the period of the report, and the filters listed in *Report.FILTERS* for
    its type of report. *dates* is a dictionary such as {"type": "LAST", "days": 30}, or {"type": "RANGE", "from":
    "2026-01-01", "to": "2026-01-31"}. See https://scm.devx.sectigo.com/reference/generate-report-v2

    Sectigo limits how often an administrator can request a report. The API responds with HTTP status 429 after that.
    """

    STREAM_VERSION = "v2"
    CHUNK_SIZE = 64 * 1024

    # Every type of report, and the filters that it has in addition to *dates*
    FILTERS = {
        "SSL_CERTS": (
            "certificateStatus", "currentStatus", "hideRequestedVia", "includeIps", "locations", "orgs", "requestVia",
        ),
        "CLIENT_CERTS": ("certificateStatus", "currentStatus", "hideRequestedVia", "orgs", "requestVia"),
        "DEVICE_CERTS": ("certificateStatus", "currentStatus", "hideRequestedVia", "orgs", "requestVia"),
        "CS_CERTS": ("certificateStatus", "currentStatus", "hideRequestedVia", "orgs", "requestVia"),
        "MARK_CERTS": ("certificateStatus", "currentStatus", "orgs", "requestVia"),
        "DELETED_CERTIFICATES": ("certTypes", "channel", "orgs"),
        "DOMAINS": ("orgs", "status"),
        "ADMINS": (),
        "ACTIVITY_LOG": (),
        "NOTIFICATION_ACTIVITY_LOG": (),
        "PK_CONTROLLER_ACTIVITY_LOG": (),
    }

    def __init__(self, client, api_version="v2"):
        """Initialize the class.

        Args:
            client: An instantiated cert_manager.Client object
            api_version: The API version to use; the default is "v2"
        """
        super().__init__(client=client, endpoint="/report", api_version=api_version)

    def get(self, report_name, **kwargs):
        """Get any type of report.

        Args:
            report_name: The type of report, which must be a key of *Report.FILTERS*. For "v1", this is the last part
                of the URL instead, such as "ssl-certificates"
            kwargs: The *dates* and other filters to use, named as they are in the API

        Returns:
            An iterator over the rows of the report, each of which is a dictionary that contains a string for every
            column. This reads the report while you use it. For "v1", this is a dictionary with the report data instead
        """
        if self.api_version != self.STREAM_VERSION:
            # The name can contain more than one part, for example "discovery/log"
            with self._explain_errors():
                return self._client.post(self._url(*report_name.split("/")), data=kwargs).json()

        return self._rows(self._stream(report_name, **kwargs))

    def download(self, report_name, path, **kwargs):
        """Save any type of report as a CSV file.

        If the connection fails before the end of the report, this raises an exception, and the file is not complete.

        Args:
            report_name: The type of report, which must be a key of *Report.FILTERS*
            path: The path of the file, which is replaced if it exists
            kwargs: The *dates* and other filters to use, named as they are in the API
        """
        # Request the report first, so that an error does not replace a file that exists
        with self._stream(report_name, **kwargs) as result, open(path, "wb") as file:
            for chunk in result.iter_content(self.CHUNK_SIZE):
                file.write(chunk)

    def _stream(self, report_name, **kwargs):
        """Request a report without reading it.

        Args:
            report_name: The type of report
            kwargs: The filters to use

        Returns:
            The requests.Response object, which has to be closed after reading it
        """
        if report_name not in self.FILTERS:
            raise ValueError(f"Unknown report {report_name}.  Valid ones are {', '.join(sorted(self.FILTERS))}.")
        reject_unknown(kwargs, ["dates", *self.FILTERS[report_name]])

        with self._explain_errors():
            return self._client.post(
                self._version_url(self.STREAM_VERSION, "stream"), headers={"Accept": "text/csv, application/json"},
                data={"type": report_name, **kwargs}, stream=True,
            )

    def _rows(self, result):
        """Yield the rows of a report, and close the response afterwards."""
        with result:
            yield from csv.DictReader(self._lines(result))

    def _lines(self, result):
        """Yield the lines of a report as text, including their line endings, which can be part of a quoted value."""
        # Without a charset, requests assumes ISO-8859-1
        has_charset = "charset" in result.headers.get("Content-Type", "").lower()
        charset = codecs.lookup(result.encoding if has_charset else "utf-8").name
        # A byte order mark would otherwise become part of the name of the first column
        decoder = codecs.getincrementaldecoder("utf-8-sig" if charset == "utf-8" else charset)()

        pending = ""
        for chunk in result.iter_content(self.CHUNK_SIZE):
            # Any other method also splits on characters that are not the end of a line in CSV, such as U+2028
            *lines, pending = (pending + decoder.decode(chunk)).split("\n")
            yield from (f"{line}\n" for line in lines)

        pending += decoder.decode(b"", final=True)
        if pending:
            yield pending

    def _get_type(self, report_name, v1_name, **kwargs):
        """Get a type of report that both versions of the API have."""
        return self.get(report_name if self.api_version == self.STREAM_VERSION else v1_name, **kwargs)

    def get_ssl_certs(self, **kwargs):
        """Get the report of SSL certificates.

        Args:
            kwargs: The *dates* to use, and any of:
                certificateStatus: What *dates* applies to: "REQUESTED", "ISSUED", "REVOKED", or "EXPIRE"
                currentStatus: "ANY", "REQUESTED", "APPROVED", "APPLIED", "ISSUED", "REVOKED", or "EXPIRED"
                orgs: A list of organization IDs
                requestVia: How it was requested: "WEB_UI", "REST_API", "ACME", "EST", "SCEP", or "OTHER"
                locations: "ALL", "MANAGED_ONLY", or "DISCOVERED_ONLY"
                includeIps: Boolean on whether to include IP addresses
                hideRequestedVia: Boolean on whether to leave out the column with how it was requested

        Returns:
            An iterator over the rows of the report. For "v1", this is a dictionary with the report data instead
        """
        return self._get_type("SSL_CERTS", "ssl-certificates", **kwargs)

    def get_client_certs(self, **kwargs):
        """Get the report of client certificates.

        Args:
            kwargs: The *dates* to use, and any of:
                certificateStatus: What *dates* applies to, for example "ENROLLED", "DOWNLOADED", or "REVOKED"
                currentStatus: For example "ANY", "ISSUED", "REVOKED", "EXPIRED", or "ENROLLED_PENDING_DOWNLOAD"
                orgs: A list of organization IDs
                requestVia: "SELF_ENROLL", "API_ENROLL", "ADMIN_ENROLL", or "BULK_ENROLL"
                hideRequestedVia: Boolean on whether to leave out the column with how it was requested

        Returns:
            An iterator over the rows of the report. For "v1", this is a dictionary with the report data instead
        """
        return self._get_type("CLIENT_CERTS", "client-certificates", **kwargs)

    def get_device_certs(self, **kwargs):
        """Get the report of device certificates.

        Args:
            kwargs: The same as for *get_client_certs*, except that the values of *requestVia* are "SELF_ENROLLMENT",
                "API", "ADMIN_ENROLLMENT", and "BULK_ENROLLMENT"

        Returns:
            An iterator over the rows of the report. For "v1", this is a dictionary with the report data instead
        """
        return self._get_type("DEVICE_CERTS", "device-certificates", **kwargs)

    def get_activity(self, **kwargs):
        """Get the report of what administrators and agents did.

        Args:
            kwargs: The *dates* to use

        Returns:
            An iterator over the rows of the report. For "v1", this is a dictionary with the report data instead
        """
        return self._get_type("ACTIVITY_LOG", "activity", **kwargs)

    def get_domains(self, **kwargs):
        """Get the report of domains and their validation.

        Args:
            kwargs: The *dates* to use, *orgs*, which is a list of organization IDs, and *status*, which is that of the
                validation

        Returns:
            An iterator over the rows of the report. For "v1", this is a dictionary with the report data instead
        """
        return self._get_type("DOMAINS", "domains", **kwargs)

    # "v1" does not have these, or did not have a method, so they always use the documented version

    def get_code_signing_certs(self, **kwargs):
        """Get the report of code signing certificates.

        Args:
            kwargs: The same as for *get_client_certs*, except that the values of *requestVia* are "API", "WEB_UI", and
                "BULK_IMPORT"

        Returns:
            An iterator over the rows of the report
        """
        return self._rows(self._stream("CS_CERTS", **kwargs))

    def get_mark_certs(self, **kwargs):
        """Get the report of mark certificates.

        Args:
            kwargs: The *dates* to use, *certificateStatus*, *currentStatus*, *orgs*, and *requestVia*. These are the
                same as for *get_ssl_certs*

        Returns:
            An iterator over the rows of the report
        """
        return self._rows(self._stream("MARK_CERTS", **kwargs))

    def get_deleted_certs(self, **kwargs):
        """Get the report of certificates that were deleted from SCM.

        Args:
            kwargs: The *dates* to use, and any of:
                certTypes: A list containing any of "SSL", "SMIME", "CodeSign", "Device", and "Mark"
                channel: How they were deleted: "UI", "API", or "POLICY"
                orgs: A list of organization IDs

        Returns:
            An iterator over the rows of the report
        """
        return self._rows(self._stream("DELETED_CERTIFICATES", **kwargs))

    def get_admins(self, **kwargs):
        """Get the report of administrators.

        Args:
            kwargs: The *dates* to use

        Returns:
            An iterator over the rows of the report
        """
        return self._rows(self._stream("ADMINS", **kwargs))

    def get_notifications(self, **kwargs):
        """Get the report of notifications that were sent.

        Args:
            kwargs: The *dates* to use

        Returns:
            An iterator over the rows of the report
        """
        return self._rows(self._stream("NOTIFICATION_ACTIVITY_LOG", **kwargs))

    def get_private_key_activity(self, **kwargs):
        """Get the report of what was done with private keys by Private Key Agents.

        Args:
            kwargs: The *dates* to use

        Returns:
            An iterator over the rows of the report
        """
        return self._rows(self._stream("PK_CONTROLLER_ACTIVITY_LOG", **kwargs))
