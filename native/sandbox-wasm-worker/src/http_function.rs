use base64::Engine as _;
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use wasmtime::Store;
use wasmtime::component::{Component, Linker, ResourceTable};
use wasmtime_wasi_http::WasiHttpCtx;
use wasmtime_wasi_http::p2::bindings::http::types::{ErrorCode, Scheme};
use wasmtime_wasi_http::p2::body::HyperOutgoingBody;
use wasmtime_wasi_http::p2::types::{HostFutureIncomingResponse, OutgoingRequestConfig};
use wasmtime_wasi_http::p2::{HttpResult, WasiHttpCtxView, WasiHttpHooks, WasiHttpView};

pub const REQUEST_SCHEMA: &str = "sandbox.wasm.http-request/v1";
pub const RESPONSE_SCHEMA: &str = "sandbox.wasm.http-response/v1";

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HttpRequestEnvelope {
    pub schema: String,
    pub request_id: String,
    pub method: String,
    pub scheme: String,
    pub authority: String,
    pub path_with_query: String,
    pub headers: BTreeMap<String, String>,
    pub body_base64: String,
}

#[derive(Clone, Copy, Debug)]
pub struct HttpBounds {
    pub max_request_headers: usize,
    pub max_request_header_bytes: usize,
    pub max_request_body_bytes: usize,
    pub max_response_headers: usize,
    pub max_response_header_bytes: usize,
    pub max_response_body_bytes: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpHeader {
    pub name: String,
    pub value_base64: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpFunctionResponse {
    pub schema: &'static str,
    pub request_id: String,
    pub status: u16,
    pub headers: Vec<HttpHeader>,
    pub trailers: Vec<HttpHeader>,
    pub body_base64: String,
    pub body_bytes: usize,
    pub body_digest: String,
}

#[derive(Default)]
pub struct DenyOutboundHttp;

impl WasiHttpHooks for DenyOutboundHttp {
    fn send_request(
        &mut self,
        _request: hyper::Request<HyperOutgoingBody>,
        _config: OutgoingRequestConfig,
    ) -> HttpResult<HostFutureIncomingResponse> {
        Err(ErrorCode::HttpRequestDenied.into())
    }
}

pub fn http_view<'a>(
    ctx: &'a mut WasiHttpCtx,
    table: &'a mut ResourceTable,
    hooks: &'a mut DenyOutboundHttp,
) -> WasiHttpCtxView<'a> {
    WasiHttpCtxView { ctx, table, hooks }
}

fn body_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

fn request_body(request: &HttpRequestEnvelope, bounds: HttpBounds) -> Result<Vec<u8>, String> {
    let body = base64::engine::general_purpose::STANDARD
        .decode(&request.body_base64)
        .map_err(|_| "HTTP request bodyBase64 must use valid base64".to_string())?;
    if base64::engine::general_purpose::STANDARD.encode(&body) != request.body_base64 {
        return Err("HTTP request bodyBase64 must use canonical base64".into());
    }
    if body.len() > bounds.max_request_body_bytes {
        return Err("HTTP request body exceeds maxRequestBodyBytes".into());
    }
    Ok(body)
}

fn validate_request(
    request: &HttpRequestEnvelope,
    bounds: HttpBounds,
) -> Result<(http::Method, http::Uri, Scheme, Vec<u8>), String> {
    if request.schema != REQUEST_SCHEMA {
        return Err(format!("HTTP request schema must be {REQUEST_SCHEMA}"));
    }
    if request.request_id.is_empty()
        || request.request_id.len() > 128
        || !request
            .request_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
    {
        return Err("HTTP requestId is invalid".into());
    }
    let method = http::Method::from_bytes(request.method.as_bytes())
        .map_err(|_| "HTTP request method is invalid".to_string())?;
    if method.as_str() != request.method || request.method != request.method.to_ascii_uppercase() {
        return Err("HTTP request method must be canonical upper-case".into());
    }
    let scheme = match request.scheme.as_str() {
        "http" => Scheme::Http,
        "https" => Scheme::Https,
        _ => return Err("HTTP request scheme must be http or https".into()),
    };
    if request.authority.is_empty()
        || request.authority.len() > 255
        || request
            .authority
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || matches!(byte, b'/' | b'\\' | b'@'))
    {
        return Err("HTTP request authority is invalid".into());
    }
    if !request.path_with_query.starts_with('/')
        || request.path_with_query.len() > 8_192
        || request.path_with_query.contains('#')
    {
        return Err("HTTP pathWithQuery is invalid".into());
    }
    let uri = http::Uri::builder()
        .scheme(request.scheme.as_str())
        .authority(request.authority.as_str())
        .path_and_query(request.path_with_query.as_str())
        .build()
        .map_err(|_| "HTTP request URI is invalid".to_string())?;
    if request.headers.len() > bounds.max_request_headers {
        return Err("HTTP request header count exceeds maxRequestHeaders".into());
    }
    let mut header_bytes = 0usize;
    for (name, value) in &request.headers {
        if name != &name.to_ascii_lowercase()
            || matches!(
                name.as_str(),
                "connection"
                    | "host"
                    | "keep-alive"
                    | "proxy-authenticate"
                    | "proxy-authorization"
                    | "proxy-connection"
                    | "te"
                    | "trailer"
                    | "transfer-encoding"
                    | "upgrade"
            )
            || http::HeaderName::from_bytes(name.as_bytes()).is_err()
            || http::HeaderValue::from_str(value).is_err()
        {
            return Err("HTTP request header is invalid, non-canonical, or hop-by-hop".into());
        }
        header_bytes = header_bytes
            .checked_add(name.len())
            .and_then(|bytes| bytes.checked_add(value.len()))
            .ok_or_else(|| "HTTP request header byte count overflowed".to_string())?;
    }
    if header_bytes > bounds.max_request_header_bytes {
        return Err("HTTP request headers exceed maxRequestHeaderBytes".into());
    }
    Ok((method, uri, scheme, request_body(request, bounds)?))
}

fn encode_fields(
    headers: &http::HeaderMap,
    max_count: usize,
    max_bytes: usize,
    field: &str,
) -> Result<Vec<HttpHeader>, String> {
    let count = headers.iter().count();
    if count > max_count {
        return Err(format!("HTTP {field} count exceeds its bound"));
    }
    let mut bytes = 0usize;
    let mut encoded = Vec::with_capacity(count);
    for (name, value) in headers {
        bytes = bytes
            .checked_add(name.as_str().len())
            .and_then(|size| size.checked_add(value.as_bytes().len()))
            .ok_or_else(|| format!("HTTP {field} byte count overflowed"))?;
        encoded.push(HttpHeader {
            name: name.as_str().to_string(),
            value_base64: base64::engine::general_purpose::STANDARD.encode(value.as_bytes()),
        });
    }
    if bytes > max_bytes {
        return Err(format!("HTTP {field} bytes exceed their bound"));
    }
    Ok(encoded)
}

async fn collect_response_body(
    mut body: HyperOutgoingBody,
    bounds: HttpBounds,
) -> Result<(Vec<u8>, Vec<HttpHeader>), String> {
    let mut bytes = Vec::new();
    let mut trailers = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| format!("HTTP response body failed: {error:?}"))?;
        match frame.into_data() {
            Ok(data) => {
                let next = bytes
                    .len()
                    .checked_add(data.len())
                    .ok_or_else(|| "HTTP response body size overflowed".to_string())?;
                if next > bounds.max_response_body_bytes {
                    return Err("HTTP response body exceeds maxResponseBodyBytes".into());
                }
                bytes.extend_from_slice(&data);
            }
            Err(frame) => {
                if let Ok(fields) = frame.into_trailers() {
                    trailers = encode_fields(
                        &fields,
                        bounds.max_response_headers,
                        bounds.max_response_header_bytes,
                        "response trailer",
                    )?;
                }
            }
        }
    }
    Ok((bytes, trailers))
}

pub fn invoke<T>(
    store: &mut Store<T>,
    component: &Component,
    linker: &Linker<T>,
    request: &HttpRequestEnvelope,
    bounds: HttpBounds,
) -> Result<HttpFunctionResponse, String>
where
    T: WasiHttpView + wasmtime_wasi::WasiView + Send + 'static,
{
    let (method, uri, scheme, body) = validate_request(request, bounds)?;
    let mut builder = hyper::Request::builder().method(method).uri(uri);
    for (name, value) in &request.headers {
        builder = builder.header(name, value);
    }
    let body = Full::new(Bytes::from(body))
        .map_err(|never| -> ErrorCode { match never {} })
        .boxed_unsync();
    let request_resource = store
        .data_mut()
        .http()
        .new_incoming_request(
            scheme,
            builder
                .body(body)
                .map_err(|_| "HTTP request construction failed".to_string())?,
        )
        .map_err(|error| format!("HTTP request resource failed: {error:#}"))?;

    let response_slot = Arc::new(Mutex::new(None));
    let callback_slot = Arc::clone(&response_slot);
    let response_out = store
        .data_mut()
        .http()
        .new_response_outparam_from_callback(move |result| {
            *callback_slot.lock().expect("HTTP response slot poisoned") = Some(result);
        })
        .map_err(|error| format!("HTTP response outparam failed: {error:#}"))?;

    let proxy =
        wasmtime_wasi_http::p2::bindings::sync::Proxy::instantiate(&mut *store, component, linker)
            .map_err(|error| format!("wasi:http/proxy instantiation failed: {error:#}"))?;
    proxy
        .wasi_http_incoming_handler()
        .call_handle(&mut *store, request_resource, response_out)
        .map_err(|error| format!("wasi:http/incoming-handler invocation failed: {error:#}"))?;

    let response = response_slot
        .lock()
        .map_err(|_| "HTTP response slot was poisoned".to_string())?
        .take()
        .ok_or_else(|| "guest did not set wasi:http response-outparam".to_string())?
        .map_err(|error| format!("guest rejected HTTP response: {error:?}"))?;
    let (parts, body) = response.into_parts();
    let headers = encode_fields(
        &parts.headers,
        bounds.max_response_headers,
        bounds.max_response_header_bytes,
        "response header",
    )?;
    let (body, trailers) = wasmtime_wasi::runtime::in_tokio(collect_response_body(body, bounds))?;
    Ok(HttpFunctionResponse {
        schema: RESPONSE_SCHEMA,
        request_id: request.request_id.clone(),
        status: parts.status.as_u16(),
        headers,
        trailers,
        body_base64: base64::engine::general_purpose::STANDARD.encode(&body),
        body_bytes: body.len(),
        body_digest: body_digest(&body),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bounds() -> HttpBounds {
        HttpBounds {
            max_request_headers: 16,
            max_request_header_bytes: 4096,
            max_request_body_bytes: 4096,
            max_response_headers: 16,
            max_response_header_bytes: 4096,
            max_response_body_bytes: 4096,
        }
    }

    fn request() -> HttpRequestEnvelope {
        HttpRequestEnvelope {
            schema: REQUEST_SCHEMA.into(),
            request_id: "request-1".into(),
            method: "POST".into(),
            scheme: "https".into(),
            authority: "sandbox.invalid".into(),
            path_with_query: "/echo?one=1".into(),
            headers: BTreeMap::from([("content-type".into(), "text/plain".into())]),
            body_base64: "aGVsbG8=".into(),
        }
    }

    #[test]
    fn validates_canonical_bounded_request() {
        validate_request(&request(), bounds()).expect("request should be admitted");
    }

    #[test]
    fn rejects_hop_by_hop_and_noncanonical_body() {
        let mut invalid = request();
        invalid.headers.insert("connection".into(), "close".into());
        assert!(
            validate_request(&invalid, bounds())
                .unwrap_err()
                .contains("hop-by-hop")
        );

        let mut invalid = request();
        invalid.body_base64 = "aGVsbG8".into();
        assert!(
            validate_request(&invalid, bounds())
                .unwrap_err()
                .contains("base64")
        );
    }

    #[test]
    fn denies_every_outbound_http_request() {
        let mut hooks = DenyOutboundHttp;
        let request = hyper::Request::new(
            Full::new(Bytes::new())
                .map_err(|never| -> ErrorCode { match never {} })
                .boxed_unsync(),
        );
        let config = OutgoingRequestConfig {
            use_tls: false,
            connect_timeout: std::time::Duration::from_secs(1),
            first_byte_timeout: std::time::Duration::from_secs(1),
            between_bytes_timeout: std::time::Duration::from_secs(1),
        };
        let error = hooks
            .send_request(request, config)
            .expect_err("outbound must be denied");
        assert!(format!("{error:?}").contains("HttpRequestDenied"));
    }
}
