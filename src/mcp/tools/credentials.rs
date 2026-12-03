//! Credentials toolset: reads (secrets never leave the gateway),
//! create/update/delete, credential-store administration, and Active
//! Directory connector verification and object search.

use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::CallToolResult;
use rmcp::{ErrorData as McpError, schemars, tool, tool_router};
use serde::{Deserialize, Serialize};

use crate::mcp::error::gateway_tool_error;
use crate::mcp::server::GvmMcpServer;

use super::common::{
    Body, DeleteParams, GetByIdParams, ListParams, create_resource, delete_resource,
    get_passthrough, json_result, list_summarized, list_summarized_query, update_resource,
};

const ROW_KEYS: &[&str] = &["id", "name", "type", "login", "inUse"];
const STORE_ROW_KEYS: &[&str] = &["id", "name", "provider", "default", "writable"];

#[tool_router(router = credentials_router, vis = "pub(crate)")]
impl GvmMcpServer {
    /// List credentials usable for authenticated scans (metadata only, no
    /// secrets).
    #[tool(
        name = "openvas_list_credentials",
        annotations(title = "List credentials", read_only_hint = true)
    )]
    pub async fn list_credentials(
        &self,
        Parameters(params): Parameters<ListParams>,
    ) -> Result<CallToolResult, McpError> {
        list_summarized(
            self.gateway(),
            "credentials",
            "credentials",
            ROW_KEYS,
            &params,
            "listing credentials",
        )
        .await
    }

    /// List the backend credential stores that `cs_*` credentials can be
    /// created in. Answers 501 on gvmd builds without credential stores.
    #[tool(
        name = "openvas_list_credential_stores",
        annotations(title = "List credential stores", read_only_hint = true)
    )]
    pub async fn list_credential_stores(&self) -> Result<CallToolResult, McpError> {
        list_summarized_query(
            self.gateway(),
            &["credential-stores"],
            &[],
            "credentialStores",
            STORE_ROW_KEYS,
            "listing credential stores",
        )
        .await
    }

    /// Get one credential store (connection settings; preference values are
    /// write-only and never returned).
    #[tool(
        name = "openvas_get_credential_store",
        annotations(title = "Get credential store", read_only_hint = true)
    )]
    pub async fn get_credential_store(
        &self,
        Parameters(params): Parameters<GetByIdParams>,
    ) -> Result<CallToolResult, McpError> {
        get_passthrough(
            self.gateway(),
            &["credential-stores", &params.id],
            "fetching the credential store",
        )
        .await
    }

    /// Update a credential store's connection settings. Idempotent (PUT):
    /// omitted fields stay unchanged; preference values are write-only.
    #[tool(
        name = "openvas_update_credential_store",
        annotations(
            title = "Update credential store",
            read_only_hint = false,
            destructive_hint = true
        )
    )]
    pub async fn update_credential_store(
        &self,
        Parameters(params): Parameters<UpdateCredentialStoreParams>,
    ) -> Result<CallToolResult, McpError> {
        let body = Body::new()
            .set_opt("active", params.active)
            .set_opt("host", params.host)
            .set_opt("path", params.path)
            .set_opt("port", params.port)
            .set_opt("comment", params.comment)
            .set_opt_json("preferences", params.preferences);
        update_resource(
            self.gateway(),
            &["credential-stores", &params.id],
            body,
            "updating the credential store",
        )
        .await
    }

    /// Ask gvmd to verify a credential store's connection.
    #[tool(
        name = "openvas_verify_credential_store",
        annotations(
            title = "Verify credential store",
            read_only_hint = false,
            destructive_hint = false
        )
    )]
    pub async fn verify_credential_store(
        &self,
        Parameters(params): Parameters<GetByIdParams>,
    ) -> Result<CallToolResult, McpError> {
        match self
            .gateway()
            .post_action_empty(&["credential-stores", &params.id, "actions", "verify"])
            .await
        {
            Ok(()) => json_result(&serde_json::json!({ "verified": true, "id": params.id })),
            Err(err) => Ok(gateway_tool_error("verifying the credential store", &err)),
        }
    }

    /// Ask gvmd to verify a saved Active Directory (`ad`) credential by
    /// binding to its directory server. Nothing is stored or changed.
    #[tool(
        name = "openvas_verify_active_directory_credential",
        annotations(
            title = "Verify Active Directory credential",
            read_only_hint = false,
            destructive_hint = false
        )
    )]
    pub async fn verify_active_directory_credential(
        &self,
        Parameters(params): Parameters<GetByIdParams>,
    ) -> Result<CallToolResult, McpError> {
        match self
            .gateway()
            .post_action_empty(&[
                "credentials",
                &params.id,
                "actions",
                "verify-active-directory",
            ])
            .await
        {
            Ok(()) => json_result(&serde_json::json!({ "verified": true, "id": params.id })),
            Err(err) => Ok(gateway_tool_error(
                "verifying the Active Directory credential",
                &err,
            )),
        }
    }

    /// Ask gvmd to verify Active Directory connector settings before saving
    /// them as a credential. Nothing is stored.
    #[tool(
        name = "openvas_verify_active_directory_connector",
        annotations(
            title = "Verify Active Directory connector",
            read_only_hint = false,
            destructive_hint = false
        )
    )]
    pub async fn verify_active_directory_connector(
        &self,
        Parameters(params): Parameters<VerifyActiveDirectoryConnectorParams>,
    ) -> Result<CallToolResult, McpError> {
        let body = Body::new()
            .set("activeDirectory", params.active_directory.into_value())
            .into_value();
        match self
            .gateway()
            .post_json_empty(&["active-directory", "credential-verifications"], &body)
            .await
        {
            Ok(()) => json_result(&serde_json::json!({ "verified": true })),
            Err(err) => Ok(gateway_tool_error(
                "verifying the Active Directory connector",
                &err,
            )),
        }
    }

    /// Search live Active Directory objects (OUs, containers, groups,
    /// computers) through a saved `ad` credential. Read-only: nothing is
    /// stored. The result is a bounded subset, not a paginated listing:
    /// `truncated` tells whether more objects exist and the counts cover
    /// only what was fetched. Narrow the search with base_dn, scope and
    /// object_types instead of raising max_results.
    #[tool(
        name = "openvas_search_active_directory_objects",
        annotations(title = "Search Active Directory objects", read_only_hint = true)
    )]
    pub async fn search_active_directory_objects(
        &self,
        Parameters(params): Parameters<SearchActiveDirectoryObjectsParams>,
    ) -> Result<CallToolResult, McpError> {
        let body = Body::new()
            .set("credentialId", params.credential_id)
            .set_opt_json("scope", params.scope)
            .set_opt("maxResults", params.max_results)
            .set_opt(
                "includeDisabledComputers",
                params.include_disabled_computers,
            )
            .set_opt("targets", params.targets)
            .set_opt("tasks", params.tasks)
            .set_opt("details", params.details)
            .set_opt("baseDn", params.base_dn)
            .set_opt("groupDn", params.group_dn)
            .set_opt_json("objectTypes", params.object_types)
            .into_value();
        match self
            .gateway()
            .post_json::<serde_json::Value>(&["active-directory", "object-searches"], &body)
            .await
        {
            Ok(found) => json_result(&found),
            Err(err) => Ok(gateway_tool_error(
                "searching Active Directory objects",
                &err,
            )),
        }
    }

    /// Get one credential by UUID (metadata only, no secrets).
    #[tool(
        name = "openvas_get_credential",
        annotations(title = "Get credential", read_only_hint = true)
    )]
    pub async fn get_credential(
        &self,
        Parameters(params): Parameters<GetByIdParams>,
    ) -> Result<CallToolResult, McpError> {
        get_passthrough(
            self.gateway(),
            &["credentials", &params.id],
            "fetching the credential",
        )
        .await
    }

    /// Create a credential for authenticated scans. `type` selects the
    /// kind (up, usk, cc, pw, smime, snmp, snmpv3, ad, or a store-backed
    /// cs_* type). Not idempotent.
    #[tool(
        name = "openvas_create_credential",
        annotations(
            title = "Create credential",
            read_only_hint = false,
            destructive_hint = false
        )
    )]
    pub async fn create_credential(
        &self,
        Parameters(params): Parameters<CreateCredentialParams>,
    ) -> Result<CallToolResult, McpError> {
        let body = Body::new()
            .set("name", params.name)
            .set_json("type", params.credential_type)
            .set_opt("comment", params.comment)
            .set_opt("login", params.login)
            .set_opt("password", params.password)
            .set_opt("privateKey", params.private_key)
            .set_opt("certificate", params.certificate)
            .set_opt("community", params.community)
            .set_opt("authAlgorithm", params.auth_algorithm)
            .set_opt("privacyAlgorithm", params.privacy_algorithm)
            .set_opt("privacyPassword", params.privacy_password)
            .set_opt("credentialStoreId", params.credential_store_id)
            .set_opt("vaultId", params.vault_id)
            .set_opt("hostIdentifier", params.host_identifier)
            .set_opt(
                "activeDirectory",
                params
                    .active_directory
                    .map(ActiveDirectoryConnector::into_value),
            );
        create_resource(
            self.gateway(),
            "credentials",
            body,
            "creating the credential",
        )
        .await
    }

    /// Update a credential (the type cannot change). Idempotent (PUT):
    /// omitted fields stay unchanged.
    #[tool(
        name = "openvas_update_credential",
        annotations(
            title = "Update credential",
            read_only_hint = false,
            destructive_hint = true
        )
    )]
    pub async fn update_credential(
        &self,
        Parameters(params): Parameters<UpdateCredentialParams>,
    ) -> Result<CallToolResult, McpError> {
        let body = Body::new()
            .set_opt("name", params.name)
            .set_opt("comment", params.comment)
            .set_opt("login", params.login)
            .set_opt("password", params.password)
            .set_opt("privateKey", params.private_key)
            .set_opt("certificate", params.certificate)
            .set_opt("community", params.community)
            .set_opt("authAlgorithm", params.auth_algorithm)
            .set_opt("privacyAlgorithm", params.privacy_algorithm)
            .set_opt("privacyPassword", params.privacy_password)
            .set_opt("credentialStoreId", params.credential_store_id)
            .set_opt("vaultId", params.vault_id)
            .set_opt("hostIdentifier", params.host_identifier)
            .set_opt(
                "activeDirectory",
                params
                    .active_directory
                    .map(ActiveDirectoryConnector::into_value),
            );
        update_resource(
            self.gateway(),
            &["credentials", &params.id],
            body,
            "updating the credential",
        )
        .await
    }

    /// Delete a credential (to the trashcan by default; `ultimate` deletes
    /// permanently). Fails with 409 if a target still uses it.
    #[tool(
        name = "openvas_delete_credential",
        annotations(
            title = "Delete credential",
            read_only_hint = false,
            destructive_hint = true
        )
    )]
    pub async fn delete_credential(
        &self,
        Parameters(params): Parameters<DeleteParams>,
    ) -> Result<CallToolResult, McpError> {
        delete_resource(
            self.gateway(),
            "credentials",
            &params,
            "deleting the credential",
        )
        .await
    }
}

/// Credential kinds accepted by the gateway's create request contract.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CredentialType {
    Ad,
    Cc,
    Pw,
    Smime,
    Snmp,
    Snmpv3,
    Up,
    Usk,
    CsPw,
    CsPgp,
    CsSmime,
    CsSnmp,
    CsUp,
    CsUsk,
}

/// Arguments for `openvas_create_credential`.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct CreateCredentialParams {
    /// Credential name
    pub name: String,
    /// Credential kind: up (username+password), usk (username+SSH key),
    /// cc (client certificate), pw (password only), smime (S/MIME
    /// certificate), snmp (v1/v2c), snmpv3, ad (Active Directory connector),
    /// or store-backed cs_up, cs_usk, cs_pw, cs_pgp, cs_smime, cs_snmp
    #[serde(rename = "type")]
    pub credential_type: CredentialType,
    /// Optional comment
    pub comment: Option<String>,
    /// Login/username (up, usk, snmp, snmpv3)
    pub login: Option<String>,
    /// Password (up, pw, snmpv3) or key passphrase (usk)
    pub password: Option<String>,
    /// PEM private key (usk)
    pub private_key: Option<String>,
    /// PEM certificate (cc, smime)
    pub certificate: Option<String>,
    /// SNMP community string (snmp)
    pub community: Option<String>,
    /// SNMP auth algorithm: md5 or sha1 (snmpv3; required for cs_snmp)
    pub auth_algorithm: Option<String>,
    /// SNMP privacy algorithm: aes or des (snmpv3, cs_snmp)
    pub privacy_algorithm: Option<String>,
    /// SNMPv3 privacy password
    pub privacy_password: Option<String>,
    /// Credential store identifier (cs_* types; see
    /// openvas_list_credential_stores)
    pub credential_store_id: Option<String>,
    /// Write-only external vault identifier (required for cs_* types)
    pub vault_id: Option<String>,
    /// Write-only external host identifier (required for cs_* types)
    pub host_identifier: Option<String>,
    /// Active Directory connector (required for, and only valid with, the ad
    /// type; host, bind_dn, base_dn, bind_password and tls_mode are required
    /// and no other credential value may be set)
    pub active_directory: Option<ActiveDirectoryConnector>,
}

/// Transport security of an Active Directory connector.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ActiveDirectoryTlsMode {
    Ldaps,
    Starttls,
}

/// Search depth below the base DN.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ActiveDirectorySearchScope {
    Base,
    Onelevel,
    Subtree,
}

/// Directory object kinds a search can select.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ActiveDirectoryObjectType {
    Ou,
    Container,
    Computer,
    Group,
}

/// Arguments for `openvas_verify_active_directory_connector`.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct VerifyActiveDirectoryConnectorParams {
    /// Connector settings to verify (host, bind_dn, base_dn, bind_password
    /// and tls_mode are required; clear_port must not be set)
    pub active_directory: ActiveDirectoryConnector,
}

/// Arguments for `openvas_search_active_directory_objects`.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct SearchActiveDirectoryObjectsParams {
    /// UUID of the saved `ad` credential to search with
    pub credential_id: String,
    /// Search depth (backend default: onelevel)
    pub scope: Option<ActiveDirectorySearchScope>,
    /// Upper bound of fetched objects (1-1000)
    pub max_results: Option<u16>,
    /// Include disabled computer accounts (backend default: true)
    pub include_disabled_computers: Option<bool>,
    /// Expand the scan targets that reference each object
    pub targets: Option<bool>,
    /// Expand the tasks of those targets (requires targets=true)
    pub tasks: Option<bool>,
    /// Include detail attributes such as operating system and SPNs
    pub details: Option<bool>,
    /// Distinguished name to search below (default: the credential's base DN)
    pub base_dn: Option<String>,
    /// Select the direct members of this group (no recursive expansion)
    pub group_dn: Option<String>,
    /// Object kinds to return (backend default: ou, computer, group)
    pub object_types: Option<Vec<ActiveDirectoryObjectType>>,
}

/// Active Directory connector settings of an `ad` credential. Unknown keys
/// are rejected: the gateway reads connector fields back in camelCase, and a
/// caller echoing those names would otherwise send an empty change.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ActiveDirectoryConnector {
    /// Directory server host name or address
    pub host: Option<String>,
    /// Directory server port (1-65535); omit for the backend default
    pub port: Option<u16>,
    /// Update only: reset the port to the backend default (not together
    /// with port)
    pub clear_port: Option<bool>,
    /// Distinguished name the connector binds as
    pub bind_dn: Option<String>,
    /// Base distinguished name searched for objects
    pub base_dn: Option<String>,
    /// Bind password (write-only, never returned)
    pub bind_password: Option<String>,
    /// Transport security
    pub tls_mode: Option<ActiveDirectoryTlsMode>,
    /// PEM CA certificate; on update an empty string clears the stored one
    pub ca_certificate: Option<String>,
}

impl ActiveDirectoryConnector {
    pub(crate) fn into_value(self) -> serde_json::Value {
        Body::new()
            .set_opt("host", self.host)
            .set_opt("port", self.port)
            .set_opt("clearPort", self.clear_port)
            .set_opt("bindDn", self.bind_dn)
            .set_opt("baseDn", self.base_dn)
            .set_opt("bindPassword", self.bind_password)
            .set_opt_json("tlsMode", self.tls_mode)
            .set_opt("caCertificate", self.ca_certificate)
            .into_value()
    }
}

/// Arguments for `openvas_update_credential`.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct UpdateCredentialParams {
    /// UUID of the credential to update
    pub id: String,
    pub name: Option<String>,
    pub comment: Option<String>,
    pub login: Option<String>,
    pub password: Option<String>,
    pub private_key: Option<String>,
    pub certificate: Option<String>,
    pub community: Option<String>,
    /// md5 or sha1
    pub auth_algorithm: Option<String>,
    /// aes or des
    pub privacy_algorithm: Option<String>,
    pub privacy_password: Option<String>,
    pub credential_store_id: Option<String>,
    pub vault_id: Option<String>,
    pub host_identifier: Option<String>,
    /// Active Directory connector changes (ad credentials only); omitted
    /// fields stay unchanged
    pub active_directory: Option<ActiveDirectoryConnector>,
}

/// One write-only credential-store preference.
#[derive(Debug, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CredentialStorePreference {
    /// Preference name
    pub name: String,
    /// Preference value (write-only, never returned)
    pub value: String,
}

/// Arguments for `openvas_update_credential_store`.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct UpdateCredentialStoreParams {
    /// Credential store identifier
    pub id: String,
    pub active: Option<bool>,
    /// Store host
    pub host: Option<String>,
    /// Store path
    pub path: Option<String>,
    /// Store port (0-65535)
    pub port: Option<u16>,
    pub comment: Option<String>,
    /// Write-only preferences (e.g. tokens) for the store backend
    pub preferences: Option<Vec<CredentialStorePreference>>,
}
