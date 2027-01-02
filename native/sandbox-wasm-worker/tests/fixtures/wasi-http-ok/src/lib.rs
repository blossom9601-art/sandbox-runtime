use std::io::Write as _;
use wasip2::http::types::{
    Fields, IncomingRequest, OutgoingBody, OutgoingResponse, ResponseOutparam,
};

struct SandboxHttpFixture;

impl wasip2::exports::http::incoming_handler::Guest for SandboxHttpFixture {
    fn handle(_request: IncomingRequest, response_out: ResponseOutparam) {
        let headers = Fields::from_list(&[(
            "content-type".to_string(),
            b"text/plain; charset=utf-8".to_vec(),
        )])
        .expect("fixture response headers");
        let response = OutgoingResponse::new(headers);
        response.set_status_code(200).expect("fixture status");
        let body = response.body().expect("fixture body");

        ResponseOutparam::set(response_out, Ok(response));
        let mut stream = body.write().expect("fixture body stream");
        stream
            .write_all(b"sandbox-wasi-http-ok")
            .expect("fixture response body");
        stream.flush().expect("fixture response flush");
        drop(stream);
        OutgoingBody::finish(body, None).expect("fixture body finish");
    }
}

wasip2::http::proxy::export!(SandboxHttpFixture);
