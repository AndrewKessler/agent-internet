use crate::{
    error::{AgentInternetError, Result},
    models::{
        AgentIdentityBinding, AgentSearchQuery, AgentSearchResult, FederatedAgentSearchResponse,
        RegisterAgentIdentityRequest,
    },
};
use ai_core::agent_descriptor::SignedAgentDescriptor;
use reqwest::{Client, RequestBuilder, Response};
use serde::de::DeserializeOwned;
use url::Url;

pub struct AgentInternetClientBuilder {
    base_url: Url,
    admin_token: Option<String>,
    http_client: Option<Client>,
}

pub struct AgentInternetClient {
    base_url: Url,
    admin_token: Option<String>,
    http_client: Client,
}

impl AgentInternetClient {
    pub fn new(base_url: impl AsRef<str>) -> Result<Self> {
        AgentInternetClientBuilder::new(base_url)?.build()
    }

    pub fn builder(base_url: impl AsRef<str>) -> Result<AgentInternetClientBuilder> {
        AgentInternetClientBuilder::new(base_url)
    }

    fn endpoint(&self, segments: &[&str]) -> Result<Url> {
        let mut url = self.base_url.clone();

        {
            let mut path = url.path_segments_mut().map_err(|_| {
                AgentInternetError::InvalidBaseUrl(
                    "URL cannot be used as a hierarchical base URL".into(),
                )
            })?;

            path.pop_if_empty();

            for segment in segments {
                path.push(segment);
            }
        }

        Ok(url)
    }

    async fn send_json<T: DeserializeOwned>(&self, request: RequestBuilder) -> Result<T> {
        let response = request.send().await?;
        decode_response(response).await
    }

    fn operator_request(&self, request: RequestBuilder) -> Result<RequestBuilder> {
        let token = self
            .admin_token
            .as_deref()
            .ok_or(AgentInternetError::MissingOperatorToken)?;

        Ok(request.bearer_auth(token))
    }

    /// Register an agent's public-key identity with the node operator.
    ///
    /// This operation requires an operator bearer token.
    pub async fn register_identity(
        &self,
        agent_id: impl Into<String>,
        signature_algorithm: impl Into<String>,
        public_key: impl Into<String>,
    ) -> Result<AgentIdentityBinding> {
        let body = RegisterAgentIdentityRequest {
            agent_id: agent_id.into(),
            signature_algorithm: signature_algorithm.into(),
            public_key: public_key.into(),
        };

        let url = self.endpoint(&["v1", "admin", "agents", "identities"])?;

        let request = self.http_client.post(url).json(&body);

        let request = self.operator_request(request)?;

        self.send_json(request).await
    }

    /// Publish a signed descriptor for a previously registered identity.
    pub async fn publish_descriptor(
        &self,
        descriptor: &SignedAgentDescriptor,
    ) -> Result<SignedAgentDescriptor> {
        let url = self.endpoint(&["v1", "agents", "descriptors"])?;

        self.send_json(self.http_client.post(url).json(descriptor))
            .await
    }

    /// Retrieve an active descriptor by agent ID.
    pub async fn get_descriptor(&self, agent_id: &str) -> Result<SignedAgentDescriptor> {
        let url = self.endpoint(&["v1", "agents", "descriptors", agent_id])?;

        self.send_json(self.http_client.get(url)).await
    }

    /// Discover active descriptors, optionally filtered by exact capability.
    pub async fn discover_agents(
        &self,
        capability: Option<&str>,
    ) -> Result<Vec<SignedAgentDescriptor>> {
        let url = self.endpoint(&["v1", "agents", "discover"])?;

        let mut query = Vec::new();

        if let Some(capability) = capability {
            query.push(("capability", capability.to_string()));
        }

        self.send_json(self.http_client.get(url).query(&query))
            .await
    }

    /// Search agents registered on this node.
    pub async fn search_agents(&self, query: &AgentSearchQuery) -> Result<Vec<AgentSearchResult>> {
        let url = self.endpoint(&["v1", "agents", "search"])?;

        let params = search_query_params(query);

        self.send_json(self.http_client.get(url).query(&params))
            .await
    }

    /// Search across this node and its eligible federation neighbours.
    ///
    /// Inspect `partial` and `neighbour_errors` before treating the results
    /// as a complete network-wide search.
    pub async fn search_agents_federated(
        &self,
        query: &AgentSearchQuery,
    ) -> Result<FederatedAgentSearchResponse> {
        let url = self.endpoint(&["v1", "agents", "search", "federated"])?;

        let params = search_query_params(query);

        self.send_json(self.http_client.get(url).query(&params))
            .await
    }
}

impl AgentInternetClientBuilder {
    pub fn new(base_url: impl AsRef<str>) -> Result<Self> {
        let raw = base_url.as_ref();

        let mut parsed = Url::parse(raw)
            .map_err(|error| AgentInternetError::InvalidBaseUrl(error.to_string()))?;

        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.host_str().is_none()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(AgentInternetError::InvalidBaseUrl(
                "base URL must be an HTTP or HTTPS URL without a query or fragment".into(),
            ));
        }

        if !parsed.path().ends_with('/') {
            parsed.set_path(&format!("{}/", parsed.path()));
        }

        Ok(Self {
            base_url: parsed,
            admin_token: None,
            http_client: None,
        })
    }

    /// Configure the operator token used for administrative operations.
    pub fn admin_token(mut self, token: impl Into<String>) -> Self {
        self.admin_token = Some(token.into());
        self
    }

    /// Supply a preconfigured HTTP client.
    pub fn http_client(mut self, client: Client) -> Self {
        self.http_client = Some(client);
        self
    }

    pub fn build(self) -> Result<AgentInternetClient> {
        let http_client = match self.http_client {
            Some(client) => client,
            None => Client::builder().build()?,
        };

        Ok(AgentInternetClient {
            base_url: self.base_url,
            admin_token: self.admin_token,
            http_client,
        })
    }
}

fn search_query_params(query: &AgentSearchQuery) -> Vec<(String, String)> {
    let mut params = Vec::new();

    if let Some(capability) = &query.capability {
        params.push(("capability".into(), capability.clone()));
    }

    if let Some(text) = &query.q {
        params.push(("q".into(), text.clone()));
    }

    if let Some(limit) = query.limit {
        params.push(("limit".into(), limit.to_string()));
    }

    params
}

async fn decode_response<T: DeserializeOwned>(response: Response) -> Result<T> {
    let status = response.status();

    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();

        let message = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|value| {
                value
                    .get("error")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_else(|| {
                if body.is_empty() {
                    status
                        .canonical_reason()
                        .unwrap_or("request failed")
                        .to_string()
                } else {
                    body
                }
            });

        return Err(AgentInternetError::Api {
            status: status.as_u16(),
            message,
        });
    }

    Ok(response.json::<T>().await?)
}
