"""Define the cert_manager.auto_install.SSLAutoInstall class."""

import logging

from ._endpoint import Endpoint

LOGGER = logging.getLogger(__name__)


class SSLAutoInstall(Endpoint):
    """Query the Sectigo Cert Manager REST API for the automatic installation of SSL certificates.

    This is for certificates that a Sectigo Orchestration Gateway (SOG) installs, which is set up when a certificate is
    enrolled with *SSL.enroll_with_keygen*. An installation has an item for each node of an endpoint (such as a web
    server) that the certificate is installed on.

    The methods that start an operation do not wait for it. Use *get* to find out if it is finished.
    """

    def __init__(self, client, api_version="v3"):
        """Initialize the class.

        Args:
            client: An instantiated cert_manager.Client object
            api_version: The API version to use; the default is "v3"
        """
        super().__init__(client=client, endpoint="/ssl", api_version=api_version)

    def _install_url(self, cert_id, *args):
        """Build a URL below the installation of a certificate."""
        return self._version_url(self.api_version, cert_id, "auto-install", "sog", *args)

    def get(self, cert_id):
        """Return the details of an installation.

        Args:
            cert_id: The certificate ID

        Returns:
            A dictionary representing the installation, including its *integralStatus*, *schedule*, *keyStore*, and
            *items*. The API responds with HTTP status 404 if the certificate has none
        """
        return self._client.get(self._install_url(cert_id)).json()

    def install(self, cert_id):
        """Start the installation on every item.

        Args:
            cert_id: The certificate ID

        Returns:
            A dictionary representing the installation
        """
        return self._client.post(self._install_url(cert_id, "install")).json()

    def install_item(self, cert_id, item_id):
        """Start the installation on one item.

        Args:
            cert_id: The certificate ID
            item_id: The ID of the item

        Returns:
            A dictionary representing the item
        """
        return self._client.post(self._install_url(cert_id, "items", item_id, "install")).json()

    def retry_item(self, cert_id, item_id):
        """Start the installation on an item again after it failed.

        Args:
            cert_id: The certificate ID
            item_id: The ID of the item

        Returns:
            A dictionary representing the item
        """
        return self._client.post(self._install_url(cert_id, "items", item_id, "retry")).json()

    def retry_keystore(self, cert_id):
        """Start the operation on the keystore again after it failed.

        Args:
            cert_id: The certificate ID

        Returns:
            A dictionary representing the keystore
        """
        return self._client.post(self._install_url(cert_id, "keystore-retry")).json()

    def restart_endpoint(self, cert_id, endpoint_id):
        """Start a restart of an endpoint, which has to have an item that is waiting for that.

        Args:
            cert_id: The certificate ID
            endpoint_id: The ID of the endpoint

        Returns:
            A dictionary representing the installation
        """
        return self._client.post(self._install_url(cert_id, "endpoints", endpoint_id, "restart")).json()

    def add_items(self, cert_id, items):
        """Add nodes to an installation.

        Args:
            cert_id: The certificate ID
            items: A list of dictionaries containing the *nodeId* of each node, and *newPort*, which is the port to use
                for the certificate. The port is required for a node that uses HTTP, and does not change for HTTPS

        Returns:
            A dictionary representing the installation
        """
        return self._client.post(self._install_url(cert_id, "items"), data={"items": items}).json()

    def update_port(self, cert_id, item_id, port):
        """Change the port that an item uses for the certificate.

        Args:
            cert_id: The certificate ID
            item_id: The ID of the item
            port: The new port

        Returns:
            An empty dictionary on success
        """
        self._client.patch(self._install_url(cert_id, "items", item_id), data={"newPort": port})

        return {}

    def delete_item(self, cert_id, item_id):
        """Remove an item from an installation.

        Args:
            cert_id: The certificate ID
            item_id: The ID of the item

        Returns:
            A dictionary representing the installation
        """
        return self._client.delete(self._install_url(cert_id, "items", item_id)).json()

    def delete_endpoint_items(self, cert_id, endpoint_id):
        """Remove every item of an endpoint from an installation.

        Args:
            cert_id: The certificate ID
            endpoint_id: The ID of the endpoint

        Returns:
            A dictionary representing the installation
        """
        return self._client.delete(self._install_url(cert_id, "endpoints", endpoint_id, "items")).json()

    def update_schedule(self, cert_id, schedule=None, auto_restart=None):
        """Change when an installation starts. Anything that is not provided does not change.

        Args:
            cert_id: The certificate ID
            schedule: A dictionary containing *mode*. "Triggered" means that the installation only starts if you use
                *install*. "Scheduled" means that it starts by itself, and also requires *fromDay*, *fromTime*,
                *tillTime*, *timeZone* (such as "UTC-04:00"), and True for each day on which it can start (*monday* to
                *sunday*)
            auto_restart: Boolean on whether to restart an endpoint if that is needed to complete the installation. This
                has to be True for the "Scheduled" mode

        Returns:
            A dictionary containing the *schedule* and *autoRestart*
        """
        data = {"schedule": schedule, "autoRestart": auto_restart}
        data = {key: value for key, value in data.items() if value is not None}

        return self._client.patch(self._install_url(cert_id, "schedule"), data=data).json()
