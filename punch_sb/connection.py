"""Connection management for Azure Service Bus."""

import logging
from dataclasses import dataclass, field
from typing import Optional

from azure.identity import (
    ClientSecretCredential,
    DefaultAzureCredential,
    ManagedIdentityCredential,
    InteractiveBrowserCredential,
)
from azure.servicebus import ServiceBusClient, ServiceBusSender, ServiceBusReceiver
from azure.servicebus.management import ServiceBusAdministrationClient

logger = logging.getLogger(__name__)


@dataclass
class SBConnection:
    """Holds Azure Service Bus connection state."""

    namespace: str
    connection_string: Optional[str] = None
    tenant_id: Optional[str] = None
    client_id: Optional[str] = None
    client_secret: Optional[str] = None
    sas_key_name: Optional[str] = None
    sas_key: Optional[str] = None
    use_default_credential: bool = False

    _client: Optional[ServiceBusClient] = field(default=None, repr=False)
    _admin_client: Optional[ServiceBusAdministrationClient] = field(default=None, repr=False)

    @property
    def fqns(self) -> str:
        """Fully qualified namespace."""
        if ".servicebus.windows.net" in self.namespace:
            return self.namespace
        return f"{self.namespace}.servicebus.windows.net"

    def _get_credential(self):
        if self.client_id and self.client_secret and self.tenant_id:
            logger.info("Using ClientSecretCredential (service principal)")
            return ClientSecretCredential(
                tenant_id=self.tenant_id,
                client_id=self.client_id,
                client_secret=self.client_secret,
            )
        if self.use_default_credential:
            logger.info("Using DefaultAzureCredential")
            return DefaultAzureCredential()
        logger.info("Using InteractiveBrowserCredential")
        return InteractiveBrowserCredential()

    def _build_connection_string(self) -> str:
        if self.connection_string:
            return self.connection_string
        if self.sas_key_name and self.sas_key:
            return (
                f"Endpoint=sb://{self.fqns}/;"
                f"SharedAccessKeyName={self.sas_key_name};"
                f"SharedAccessKey={self.sas_key}"
            )
        raise ValueError(
            "Provide either a connection string, SAS key, or AAD credentials"
        )

    def get_client(self) -> ServiceBusClient:
        if self._client:
            return self._client
        if self.connection_string or (self.sas_key_name and self.sas_key):
            conn_str = self._build_connection_string()
            self._client = ServiceBusClient.from_connection_string(conn_str)
        else:
            cred = self._get_credential()
            self._client = ServiceBusClient(self.fqns, credential=cred)
        return self._client

    def get_admin_client(self) -> ServiceBusAdministrationClient:
        if self._admin_client:
            return self._admin_client
        if self.connection_string or (self.sas_key_name and self.sas_key):
            conn_str = self._build_connection_string()
            self._admin_client = ServiceBusAdministrationClient.from_connection_string(conn_str)
        else:
            cred = self._get_credential()
            self._admin_client = ServiceBusAdministrationClient(self.fqns, credential=cred)
        return self._admin_client

    def close(self):
        if self._client:
            self._client.close()
        self._admin_client = None