wit_bindgen::generate!({ path: "wit", world: "wasi:http/service", generate_all });
use exports::wasi::http::handler::Guest;
use wasi::http::types::{ErrorCode, Fields, Request, Response};
use wit_bindgen::StreamResult;
struct Template;
export!(Template);

impl Guest for Template {
    async fn handle(request: Request) -> Result<Response, ErrorCode> {
        let path = request.get_path_with_query().unwrap_or_default();
        assert_eq!(path, "/step");
        let (_, completion) = wit_future::new(|| Ok(()));
        let (mut input, trailers) = Request::consume_body(request, completion);
        let mut bytes = Vec::new();
        loop {
            let (status, chunk) = input.read(Vec::with_capacity(4096)).await;
            bytes.extend_from_slice(&chunk);
            if bytes.len() > 1024 * 1024 { return Err(ErrorCode::HttpRequestBodySize(None)); }
            if status == StreamResult::Dropped { break; }
        }
        let _ = trailers.await?;
        let input: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let old = input["state"].as_i64().unwrap();
        let next = old.checked_add(input["input"].as_i64().unwrap()).unwrap();
        let result = serde_json::json!({"id":input["id"],"state":next,"output":next});
        let output = result.to_string().into_bytes();
        let content_type = "application/json";
        let fields = Fields::from_list(&[("content-type".into(), content_type.as_bytes().to_vec())]).unwrap();
        let (mut writer, reader) = wit_stream::new();
        let (trailer_writer, trailer_reader) = wit_future::new(|| Ok(None));
        wit_bindgen::spawn_local(async move {
            for chunk in output.chunks(1024) { let rest = writer.write_all(chunk.to_vec()).await; if !rest.is_empty() { break; } }
            drop(writer);
            let _ = trailer_writer.write(Ok(None)).await;
        });
        let (response, _) = Response::new(fields, Some(reader), trailer_reader);
        Ok(response)
    }
}
