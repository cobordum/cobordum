//! Exercise the real HTTP adapter over loopback, including the final stream event.
use super::*;
use ModelApiFormat::{
    AnthropicMessages as Messages, OllamaNative as Ollama, OpenaiChatCompletions as Chat,
    OpenaiResponses as Responses,
};
use serde_json::{Value, json};
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

fn provider() -> ReqwestModelProvider {
    ReqwestModelProvider::new(SsrfPolicy {
        allow_loopback: true,
        allowlist: vec![],
    })
    .unwrap()
}

fn request(
    server: &MockServer,
    api_format: ModelApiFormat,
    stream_deltas: bool,
) -> ModelInvokeRequest {
    ModelInvokeRequest {
        options: Default::default(),
        api_format,
        api_variant: ModelApiVariant::Default,
        base_url: server.uri(),
        endpoint_path: None,
        model_name: "test-model".into(),
        auth_header_name: None,
        auth_header_value: None,
        extra_headers: vec![],
        system_instruction: "first".into(),
        messages: vec![
            ModelChatMessage::System {
                content: "second".into(),
            },
            ModelChatMessage::User {
                content: "question".into(),
            },
        ],
        tools: vec![],
        max_output_tokens: Some(23),
        reasoning_effort: Some("low".into()),
        stream_deltas,
    }
}

async fn invoke(
    format: ModelApiFormat,
    stream: bool,
    body: impl Into<String>,
) -> DomainResult<ModelInvokeResponse> {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body.into()))
        .mount(&server)
        .await;
    provider().invoke(request(&server, format, stream)).await
}

fn sse(events: &[Value]) -> String {
    events
        .iter()
        .map(|event| format!("data: {event}\r\n\r\n"))
        .collect()
}

fn function(id: &str, args: Value) -> Value {
    json!({"id":id, "index":0, "type":"function", "function":{"name":"run","arguments":args}})
}

fn chat(reason: &str, calls: Vec<Value>, stream: bool) -> String {
    let name = if stream { "delta" } else { "message" };
    let value = json!({"choices":[{(name):{"tool_calls":calls},"finish_reason":reason}],"usage":{"completion_tokens":9}});
    if stream {
        sse(&[value]) + "data: [DONE]\n\n"
    } else {
        value.to_string()
    }
}

fn response_item(id: &str, args: Value) -> Value {
    json!({"type":"function_call","id":"item_1","call_id":id,"name":"run","arguments":args})
}

fn messages_call(id: &str, input: Value) -> Value {
    json!({"type":"tool_use","id":id,"name":"run","input":input})
}

fn messages_stream(input: Value, fragment: &str, reason: &str) -> String {
    sse(&[
        json!({"type":"message_start","message":{"model":"served"}}),
        json!({"type":"content_block_start","index":0,"content_block":messages_call("one", input)}),
        json!({"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":fragment}}),
        json!({"type":"content_block_stop","index":0}),
        json!({"type":"message_delta","delta":{"stop_reason":reason},"usage":{"output_tokens":9}}),
        json!({"type":"message_stop"}),
    ])
}

fn assert_stop(resp: &ModelInvokeResponse, reason: ModelOutputStopReason) {
    assert_eq!(resp.stop_reason, reason);
    assert_eq!(
        resp.deltas.last(),
        Some(&ModelDeltaKind::MessageStop {
            stop: StreamMessageStop {
                reason: map_stream_stop_reason(reason),
                usage: resp.usage.clone()
            }
        })
    );
    if reason != ModelOutputStopReason::ToolUse {
        assert!(resp.tool_calls.is_empty());
        assert!(!resp.deltas.iter().any(|d| matches!(
            d,
            ModelDeltaKind::BlockStart {
                block: StreamBlockStart::ToolUse { .. },
                ..
            } | ModelDeltaKind::ToolArgumentsDelta { .. }
        )));
    }
}

#[tokio::test]
async fn interrupted_json_and_streams_never_expose_partial_calls() {
    use ModelOutputStopReason::{ContentFilter, MaxTokens, Refusal};
    for stream in [false, true] {
        let ollama = json!({"done":true, "done_reason":"length","eval_count":9,
            "message":{"tool_calls":[function("one",json!({}))]}})
        .to_string();
        let resp = invoke(Ollama, stream, ollama).await.unwrap();
        assert_stop(&resp, MaxTokens);
        assert_eq!(resp.usage.output_tokens_total, 9);
        for (finish, expected) in [("length", MaxTokens), ("content_filter", ContentFilter)] {
            let resp = invoke(
                Chat,
                stream,
                chat(finish, vec![function("one", json!("{"))], stream),
            )
            .await
            .unwrap();
            assert_stop(&resp, expected);
            assert_eq!(resp.usage.output_tokens_total, 9);
            let final_obj = json!({"status":"incomplete","incomplete_details":{"reason": if finish=="length" {"max_output_tokens"} else {finish}},
                "output":[response_item("one",json!("{"))], "usage":{"output_tokens":9}});
            let wire = if stream {
                sse(&[
                    json!({"type":"response.output_item.added","output_index":0,"item":response_item("one",json!(""))}),
                    json!({"type":"response.function_call_arguments.delta","output_index":0,"delta":"{"}),
                    json!({"type":"response.incomplete","response":final_obj}),
                ])
            } else {
                final_obj.to_string()
            };
            let resp = invoke(Responses, stream, wire).await.unwrap();
            assert_stop(&resp, expected);
            assert_eq!(resp.usage.output_tokens_total, 9);
        }
        for (finish, expected) in [("max_tokens", MaxTokens), ("refusal", Refusal)] {
            let wire = if stream {
                messages_stream(json!({}), "{", finish)
            } else {
                json!({"stop_reason":finish, "content":[messages_call("one",json!({}))],"usage":{"output_tokens":9}}).to_string()
            };
            let resp = invoke(Messages, stream, wire).await.unwrap();
            assert_stop(&resp, expected);
            assert_eq!(resp.usage.output_tokens_total, 9);
        }
    }
}

#[tokio::test]
async fn eof_and_premature_markers_fail_for_every_protocol() {
    let cases = [
        (
            Ollama,
            json!({"message":{"content":"partial"},"done":false}).to_string(),
        ),
        (
            Chat,
            sse(&[json!({"choices":[{"delta":{"content":"partial"},"finish_reason":"stop"}]})]),
        ),
        (Chat, "data: [DONE]\n\n".into()),
        (
            Messages,
            sse(&[json!({"type":"message_delta","delta":{"stop_reason":"end_turn"}})]),
        ),
        (Messages, sse(&[json!({"type":"message_stop"})])),
        (
            Responses,
            sse(&[json!({"type":"response.output_text.delta","delta":"partial"})]),
        ),
        (Responses, "data: [DONE]\n\n".into()),
        (Responses, sse(&[json!({"type":"response.completed"})])),
    ];
    for (fmt, wire) in cases {
        assert_eq!(
            invoke(fmt, true, wire).await.unwrap_err().code,
            ErrorCode::UpstreamUnavailable,
            "{fmt:?}"
        );
    }
}

#[tokio::test]
async fn errors_inside_successful_http_responses_are_not_empty_answers() {
    for fmt in [Ollama, Chat, Messages, Responses] {
        let error = if fmt == Ollama {
            json!({"error":"model missing"})
        } else {
            json!({"type":"error","error":{"message":"model missing"}})
        };
        for stream in [false, true] {
            let wire = if !stream || fmt == Ollama {
                error.to_string()
            } else {
                sse(std::slice::from_ref(&error))
            };
            let err = invoke(fmt, stream, wire).await.unwrap_err();
            assert_eq!(err.code, ErrorCode::UpstreamUnavailable);
            assert!(err.message.contains("model missing"), "{fmt:?} {err:?}");
        }
        assert!(invoke(fmt, false, "{}").await.is_err(), "{fmt:?}");
    }
    for status in ["failed", "cancelled", "queued", "in_progress"] {
        assert!(
            invoke(
                Responses,
                false,
                json!({"status":status,"output":[response_item("one",json!("{}"))]}).to_string()
            )
            .await
            .is_err()
        );
    }
}

#[tokio::test]
async fn an_unusable_completed_response_reports_its_usage() {
    let tokens = json!({"input_tokens":7,"output_tokens":3});
    let chat = |choice: Value| json!({"choices":[choice],"usage":{"prompt_tokens":7,"completion_tokens":3}});
    let call = vec![function("one", json!("{"))];
    let responses = json!({
        "status":"completed","output":[response_item("one", json!("{"))],"usage":tokens
    });
    let conflict = json!({"status":"completed","output":[],"usage":tokens});
    let item = json!({"type":"function_call","call_id":"one","name":"run","arguments":""});
    for (fmt, stream, wire) in [
        (
            Chat,
            false,
            chat(json!({"finish_reason":"tool_calls","message":{"tool_calls":call}})).to_string(),
        ),
        (
            Chat,
            true,
            sse(&[chat(json!({"finish_reason":"stop","delta":{"tool_calls":[
                {"index":0,"id":"one","function":{"name":"run","arguments":"{}"}}
            ]}}))])
                + "data: [DONE]\n\n",
        ),
        (Responses, false, responses.to_string()),
        (
            Responses,
            true,
            sse(&[
                json!({"type":"response.output_item.added","output_index":0,"item":item}),
                json!({"type":"response.completed","response":conflict}),
            ]),
        ),
        (
            Messages,
            false,
            json!({"stop_reason":"tool_use","content":[],"usage":tokens}).to_string(),
        ),
    ] {
        let error = invoke(fmt, stream, wire).await.unwrap_err();
        let usage = error.billed_usage.expect("reported usage");
        assert_eq!(
            (usage.input_tokens_total, usage.output_tokens_total),
            (7, 3),
            "{fmt:?} {stream}"
        );
    }
    let tail = json!({"choices":[],"usage":{"prompt_tokens":7,"completion_tokens":3}});
    let ollama = json!({"message":{"content":"hi"},"done":true,"done_reason":"new_reason",
        "prompt_eval_count":7,"eval_count":3})
    .to_string();
    for (fmt, stream, wire) in [
        (
            Chat,
            false,
            chat(json!({"finish_reason":"eos","message":{"content":"hi"}})).to_string(),
        ),
        (
            Chat,
            true,
            sse(&[
                json!({"choices":[{"finish_reason":"eos","delta":{"content":"hi"}}]}),
                tail,
            ]) + "data: [DONE]\n\n",
        ),
        (
            Responses,
            false,
            json!({"status":"completed","usage":tokens}).to_string(),
        ),
        (
            Messages,
            false,
            json!({"stop_reason":"new_reason","content":[],"usage":tokens}).to_string(),
        ),
        (
            Messages,
            true,
            sse(&[
                json!({"type":"message_start","message":{"usage":{"input_tokens":7}}}),
                json!({"type":"message_delta","delta":{"stop_reason":"new_reason"},
                    "usage":{"output_tokens":3}}),
                json!({"type":"message_stop"}),
            ]),
        ),
        (Ollama, false, ollama.clone()),
        (Ollama, true, ollama),
    ] {
        let error = invoke(fmt, stream, wire).await.unwrap_err();
        let usage = error.billed_usage.expect("reported usage");
        let total = (usage.input_tokens_total, usage.output_tokens_total);
        assert_eq!(total, (7, 3), "{fmt:?} {stream}");
    }
    let full = json!({"stop_reason":"model_context_window_exceeded",
        "content":[{"type":"text","text":"partial"}],"usage":tokens});
    let cut = invoke(Messages, false, full.to_string()).await.unwrap();
    assert_eq!(cut.stop_reason, ModelOutputStopReason::MaxTokens);
    let failed = invoke(Chat, false, "{}").await.unwrap_err();
    assert!(failed.billed_usage.is_none());
}

#[tokio::test]
async fn invalid_tool_arguments_never_become_an_executable_empty_object() {
    for args in [
        json!("{"),
        json!("null"),
        json!("[1]"),
        json!(null),
        json!(false),
    ] {
        let final_obj = json!({"status":"completed","output":[response_item("one",args.clone())]});
        for (fmt, stream, wire) in [
            (
                Chat,
                false,
                chat("tool_calls", vec![function("one", args.clone())], false),
            ),
            (
                Chat,
                true,
                chat("tool_calls", vec![function("one", args.clone())], true),
            ),
            (Responses, false, final_obj.to_string()),
            (
                Responses,
                true,
                sse(&[json!({"type":"response.completed","response":final_obj})]),
            ),
            (
                Ollama,
                false,
                json!({"message":{"tool_calls":[function("one",args.clone())]},"done":true})
                    .to_string(),
            ),
            (
                Ollama,
                true,
                json!({"message":{"tool_calls":[function("one",args.clone())]},"done":true})
                    .to_string(),
            ),
            (
                Messages,
                false,
                json!({"stop_reason":"tool_use","content":[messages_call("one",args.clone())]})
                    .to_string(),
            ),
            (
                Messages,
                true,
                messages_stream(json!({}), args.as_str().unwrap_or("true"), "tool_use"),
            ),
        ] {
            assert_eq!(
                invoke(fmt, stream, wire).await.unwrap_err().code,
                ErrorCode::UpstreamUnavailable,
                "{fmt:?} {stream} {args}"
            );
        }
    }
}

#[tokio::test]
async fn tool_ids_and_names_must_identify_a_single_call() {
    for id in ["one", " "] {
        for (fmt,wire) in [
            (Chat,chat("tool_calls",vec![function("one",json!("{}")), function(id,json!("{}"))],false)),
            (Responses,json!({"status":"completed","output":[response_item("one",json!("{}")),response_item(id,json!("{}"))]}).to_string()),
            (Messages,json!({"stop_reason":"tool_use","content":[messages_call("one",json!({})),messages_call(id,json!({}))]}).to_string()),
            (Ollama,json!({"done":true,"message":{"tool_calls":[function("one",json!({})),function(id,json!({}))]}}).to_string()),
        ] {
            assert!(invoke(fmt,false,wire).await.is_err(),"{fmt:?} {id}");
        }
    }
    for call in [
        json!({"function":{"name":"run","arguments":"{}"}}),
        json!({"id":"one","function":{"arguments":"{}"}}),
    ] {
        assert!(
            invoke(Chat, false, chat("tool_calls", vec![call], false))
                .await
                .is_err()
        );
    }
    let no_id = json!({"function":{"name":"run","arguments":{}}});
    let native = invoke(
        Ollama,
        true,
        json!({"done":true,"message":{"tool_calls":[no_id,no_id]}}).to_string(),
    )
    .await
    .unwrap();
    assert_stop(&native, ModelOutputStopReason::ToolUse);
    assert_ne!(
        native.tool_calls[0].provider_call_id,
        native.tool_calls[1].provider_call_id
    );
}

#[tokio::test]
async fn chat_parallel_fragments_have_consistent_deltas_and_final_ids() {
    let wire = sse(&[
        json!({"choices":[{"delta":{"tool_calls":[
            {"index":0,"function":{"name":"get_","arguments":"{"}},
            {"index":1,"id":"second","function":{"name":"run","arguments":"{}"}}
        ]}}]}),
        json!({"choices":[{"finish_reason":"tool_calls","delta":{"tool_calls":[
            {"index":0,"id":"first","function":{"name":"time","arguments":"\"tz\":1}"}}
        ]}}]}),
    ]) + "data: [DONE]";
    let resp = invoke(Chat, true, wire).await.unwrap();
    assert_stop(&resp, ModelOutputStopReason::ToolUse);
    assert_eq!(resp.tool_calls.len(), 2);
    assert_eq!(resp.tool_calls[0].arguments, json!({"tz":1}));
    let starts: Vec<_> = resp
        .deltas
        .iter()
        .filter_map(|d| match d {
            ModelDeltaKind::BlockStart {
                block:
                    StreamBlockStart::ToolUse {
                        tool_call_id,
                        tool_name,
                    },
                ..
            } => Some((tool_call_id.as_str(), tool_name.as_str())),
            _ => None,
        })
        .collect();
    assert_eq!(starts, vec![("first", "get_time"), ("second", "run")]);
}

#[tokio::test]
async fn messages_keeps_initial_input_and_rejects_unclosed_tools() {
    let native = invoke(
        Messages,
        true,
        messages_stream(json!({"key":7}), "", "tool_use"),
    )
    .await
    .unwrap();
    assert_eq!(native.tool_calls[0].arguments, json!({"key":7}));
    let partial = sse(&[
        json!({"type":"message_start","message":{}}),
        json!({"type":"content_block_start","index":0,"content_block":messages_call("one",json!({}))}),
        json!({"type":"message_delta","delta":{"stop_reason":"tool_use"}}),
        json!({"type":"message_stop"}),
    ]);
    assert!(invoke(Messages, true, partial).await.is_err());
}

#[tokio::test]
async fn responses_final_snapshot_supplies_all_messages_and_tool_deltas() {
    let msg = |text: &str| json!({"type":"message","content":[{"type":"output_text","text":text}]});
    let obj = json!({"status":"completed","output":[msg("A"),msg("B"),response_item("one",json!("{\"key\":3}"))]});
    for stream in [true, false] {
        let wire = if stream {
            sse(&[json!({"type":"response.completed","response":obj})])
        } else {
            obj.to_string()
        };
        let resp = invoke(Responses, stream, wire).await.unwrap();
        assert_stop(&resp, ModelOutputStopReason::ToolUse);
        assert_eq!(resp.text, "AB");
        assert_eq!(resp.tool_calls[0].arguments, json!({"key":3}));
        assert!(
            resp.deltas
                .iter()
                .any(|d| matches!(d, ModelDeltaKind::ToolArgumentsDelta { .. }))
        );
    }
}

#[tokio::test]
async fn refusal_content_is_a_refusal_even_when_status_is_completed() {
    for (fmt, obj) in [
        (
            Responses,
            json!({"status":"completed","output":[{"type":"message","content":[{"type":"refusal","refusal":"declined"}]}]}),
        ),
        (
            Chat,
            json!({"choices":[{"message":{"content":null,"refusal":"declined"},"finish_reason":"stop"}]}),
        ),
    ] {
        let resp = invoke(fmt, false, obj.to_string()).await.unwrap();
        assert_stop(&resp, ModelOutputStopReason::Refusal);
        assert_eq!(resp.text, "declined");
    }
}

#[tokio::test]
async fn response_fragments_and_final_item_must_describe_the_same_call() {
    let events = |final_id: &str, final_args: &str| {
        sse(&[
            json!({"type":"response.output_item.added","output_index":0,"item":response_item("one",json!(""))}),
            json!({"type":"response.function_call_arguments.delta","output_index":0,"item_id":"item_1","delta":"{"}),
            json!({"type":"response.function_call_arguments.delta","output_index":0,"item_id":"item_1","delta":"\"key\":3}"}),
            json!({"type":"response.function_call_arguments.done","output_index":0,"item_id":"item_1","arguments":"{\"key\":3}"}),
            json!({"type":"response.output_item.done","output_index":0,"item":response_item("one",json!("{\"key\":3}"))}),
            json!({"type":"response.completed","response":{"status":"completed","output":[response_item(final_id,json!(final_args))]}}),
        ])
    };
    let resp = invoke(Responses, true, events("one", r#"{"key":3}"#))
        .await
        .unwrap();
    assert_stop(&resp, ModelOutputStopReason::ToolUse);
    assert_eq!(resp.tool_calls.len(), 1);
    assert_eq!(resp.tool_calls[0].provider_call_id, "one");
    assert_eq!(resp.tool_calls[0].arguments, json!({"key":3}));
    assert_eq!(
        resp.deltas
            .iter()
            .filter(|d| matches!(d, ModelDeltaKind::ToolArgumentsDelta { .. }))
            .count(),
        2
    );
    assert!(
        invoke(Responses, true, events("other", r#"{"key":3}"#))
            .await
            .is_err()
    );
    assert!(
        invoke(Responses, true, events("one", r#"{"key":4}"#))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn invalid_stop_combinations_and_conflicting_stream_ids_are_errors() {
    let call = function("one", json!("{}"));
    for stream in [true, false] {
        for stop in ["stop", "error", "unknown"] {
            assert!(
                invoke(Chat, stream, chat(stop, vec![call.clone()], stream))
                    .await
                    .is_err()
            );
        }
        assert!(
            invoke(Chat, stream, chat("tool_calls", vec![], stream))
                .await
                .is_err()
        );
    }
    let wire = sse(&[
        json!({"choices":[{"delta":{"tool_calls":[call]}}]}),
        json!({"choices":[{"delta":{"tool_calls":[{"id":"other","index":0}]},"finish_reason":"tool_calls"}]}),
    ]) + "data: [DONE]";
    assert!(invoke(Chat, true, wire).await.is_err());
    let conflicting = sse(&[
        json!({"type":"response.incomplete","response":{"status":"completed","output":[response_item("one",json!("{}"))]}}),
    ]);
    assert!(invoke(Responses, true, conflicting).await.is_err());
}

#[tokio::test]
async fn multiline_sse_and_trailing_usage_preserve_cached_totals() {
    let wire = concat!(
        ": keepalive\n\n",
        "data: {\"choices\":[\r\n",
        "data: {\"finish_reason\":\"stop\",\"delta\":{\"content\":\"ok\"}}]}\r\n\r\n",
        "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5,\"prompt_tokens_details\":{\"cached_tokens\":7}}}\n\n",
        "data: [DONE]"
    );
    let resp = invoke(Chat, true, wire).await.unwrap();
    assert_stop(&resp, ModelOutputStopReason::EndTurn);
    assert_eq!(resp.text, "ok");
    assert_eq!(resp.usage.uncached_input_tokens, Some(3));
    assert_eq!(resp.usage.cache_read_input_tokens, Some(7));
    assert_eq!(resp.usage.output_tokens_total, 5);
}

#[tokio::test]
async fn openrouter_repeats_an_empty_choice_next_to_the_usage() {
    let last = |choice: Value| {
        sse(&[
            json!({"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":null}]}),
            json!({"choices":[{"index":0,"delta":{"content":""},"finish_reason":"stop"}]}),
            json!({"choices":[choice],"usage":{"prompt_tokens":10,"completion_tokens":5}}),
        ]) + "data: [DONE]\n\n"
    };
    for finish in [json!("stop"), json!(null)] {
        let choice = json!({"index":0,"delta":{"role":"assistant","content":""},
            "finish_reason":finish,"native_finish_reason":finish});
        let resp = invoke(Chat, true, last(choice)).await.unwrap();
        assert_stop(&resp, ModelOutputStopReason::EndTurn);
        assert_eq!(resp.text, "ok");
        assert_eq!(resp.usage.input_tokens_total, 10);
        assert_eq!(resp.usage.output_tokens_total, 5);
    }
    for choice in [
        json!({"index":0,"delta":{"content":"more"},"finish_reason":null}),
        json!({"index":0,"delta":{"reasoning":"more"},"finish_reason":"stop"}),
        json!({"index":0,"delta":{"tool_calls":[{"index":0}]},"finish_reason":"stop"}),
        json!({"index":0,"delta":{"content":""},"finish_reason":"length"}),
    ] {
        let error = invoke(Chat, true, last(choice.clone())).await.unwrap_err();
        assert!(error.message.contains("after finish_reason"), "{choice}");
    }
}

#[tokio::test]
async fn requests_preserve_instructions_policy_and_per_route_options() {
    use ModelApiVariant::{Default as Direct, Openrouter};
    for (fmt, variant) in [
        (Ollama, Direct),
        (Messages, Direct),
        (Responses, Direct),
        (Chat, Direct),
        (Chat, Openrouter),
    ] {
        let server = MockServer::start().await;
        let reply = match fmt {
            Chat => json!({"choices":[{"finish_reason":"stop","message":{"content":"ok"}}]}),
            Ollama => json!({"done":true,"message":{"content":"ok"}}),
            Messages => json!({"stop_reason":"end_turn","content":[{"type":"text","text":"ok"}]}),
            Responses => json!({"status":"completed","output_text":"ok"}),
        };
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(reply))
            .mount(&server)
            .await;
        let mut req = request(&server, fmt, false);
        req.api_variant = variant;
        req.options.conversation_key = Some("stable".to_owned());
        req.options.cache_retention = CacheRetention::Long;
        req.options.context_window_tokens = Some(32768);
        req.options.variant=json!({
            "model":"override", "messages":[], "input":[], "instructions":"override",
            "system":"override", "stream":true, "store":true, "tools":[{}], "think":false,
            "reasoning_effort":"override", "reasoning":{"effort":"override"},"output_config":{"effort":"override"},
            "max_tokens":9000, "max_completion_tokens":8000, "max_output_tokens":7000, "options":{"num_predict":6000},
            "temperature":0.2,"top_k":4,"provider":{"only":["local"]},
            "prompt_cache_key":"override","cache_control":{"type":"override"}
        }).as_object().unwrap().clone();
        provider().invoke(req.clone()).await.unwrap();
        req.options.cache_retention = CacheRetention::None;
        provider().invoke(req).await.unwrap();
        let requests = server.received_requests().await.unwrap();
        let sent: Value = serde_json::from_slice(&requests[0].body).unwrap();
        let none: Value = serde_json::from_slice(&requests[1].body).unwrap();
        assert!(none.get("prompt_cache_key").is_none() && none.get("cache_control").is_none());
        assert_eq!(sent["model"], "test-model");
        assert_eq!(sent["stream"], false);
        assert!(sent.get("tools").is_none());
        assert!(sent.get("max_completion_tokens").is_none());
        if variant == Openrouter {
            assert_eq!(sent["provider"], json!({"only":["local"]}));
            assert_eq!(sent["top_k"], 4);
            assert!(sent.get("prompt_cache_key").is_none());
        } else {
            assert!(sent.get("provider").is_none());
            if matches!(fmt, Chat | Responses) {
                assert_eq!(sent["prompt_cache_key"], "stable");
            }
        }
        if fmt != Ollama {
            assert_eq!(sent["temperature"], 0.2);
        }
        match fmt {
            Chat | Ollama => {
                assert_eq!(sent["messages"][0]["content"], "first");
                assert_eq!(sent["messages"][1]["content"], "second");
                assert_eq!(sent["messages"][2]["content"], "question");
                if fmt == Chat {
                    assert_eq!(sent["reasoning_effort"], "low");
                    assert_eq!(sent["max_tokens"], 23);
                } else {
                    assert_eq!(
                        sent["options"],
                        json!({"num_predict":23,"num_ctx":32768,"temperature":0.2,"top_k":4})
                    );
                    assert_eq!(sent["think"], true);
                }
            }
            Messages => {
                assert_eq!(sent["system"], "first\n\nsecond");
                assert_eq!(sent["messages"][0]["content"], "question");
                assert_eq!(sent["max_tokens"], 23);
                assert_eq!(sent["output_config"]["effort"], "low");
                assert_eq!(
                    sent["cache_control"],
                    json!({"type":"ephemeral","ttl":"1h"})
                );
            }
            Responses => {
                assert_eq!(sent["instructions"], "first");
                assert_eq!(
                    sent["input"][0],
                    json!({"role":"system","content":"second"})
                );
                assert_eq!(sent["input"][1]["content"], "question");
                assert_eq!(sent["max_output_tokens"], 23);
                assert_eq!(sent["reasoning"]["effort"], "low");
                assert_eq!(sent["store"], false);
            }
        }
    }
}

#[tokio::test]
async fn rate_limiting_preserves_retry_after_for_json_and_streams() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "12"))
        .mount(&server)
        .await;
    for stream in [true, false] {
        let err = provider()
            .invoke(request(&server, Chat, stream))
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::RateLimited);
        assert_eq!(err.retry_after_seconds, Some(12));
    }
}

#[tokio::test]
async fn discovery_preserves_routable_ids_and_checked_token_limits() {
    let server = MockServer::start().await;
    Mock::given(method("GET")).respond_with(ResponseTemplate::new(200).set_body_json(json!({
        "data":[
            {"id":"vendor/model","name":"Human label","context_length":4096,
                "top_provider":{"max_completion_tokens":700},"supported_parameters":["tools"]},
            {"id":"vendor/other","context_length":4294967299u64,"max_output_tokens":0,"supported_parameters":["reasoning"]}
        ]
    }))).mount(&server).await;
    let models = provider()
        .list_models(Chat, &server.uri(), None)
        .await
        .unwrap();
    assert_eq!(models[0].id, "vendor/model");
    assert_eq!(models[0].context_window_tokens, Some(4096));
    assert_eq!(models[0].max_output_tokens, Some(700));
    assert!(models[0].supports_tools && !models[0].supports_reasoning);
    assert_eq!(models[1].context_window_tokens, None);
    assert_eq!(models[1].max_output_tokens, None);
    assert!(!models[1].supports_tools && models[1].supports_reasoning);
}

#[tokio::test]
async fn discovery_reads_what_anthropic_and_ollama_publish() {
    for (format, reply, limits, tools, reasoning) in [
        (
            Messages,
            json!({"data":[{"type":"model","id":"small","max_input_tokens":200000,"max_tokens":64000,
                "capabilities":{"effort":{"supported":false},"thinking":{"supported":true}}}]}),
            (Some(200_000), Some(64_000)),
            true,
            false,
        ),
        (
            Ollama,
            json!({"models":[{"name":"small","capabilities":["completion","thinking"]}]}),
            (None, None),
            false,
            true,
        ),
        (
            Ollama,
            json!({"models":[{"name":"small"}]}),
            (None, None),
            true,
            true,
        ),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(reply))
            .mount(&server)
            .await;
        let models = provider()
            .list_models(format, &server.uri(), None)
            .await
            .unwrap();
        let model = &models[0];
        let found = (model.context_window_tokens, model.max_output_tokens);
        assert_eq!(found, limits);
        assert_eq!(model.supports_tools, tools);
        assert_eq!(model.supports_reasoning, reasoning);
    }
}

#[tokio::test]
async fn streamed_tool_between_text_blocks_preserves_preview_order() {
    let events = sse(&[
        json!({"type":"message_start","message":{}}),
        json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":"before "}}),
        json!({"type":"content_block_stop","index":0}),
        json!({"type":"content_block_start","index":1,"content_block":messages_call("one",json!({}))}),
        json!({"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"x\":1}"}}),
        json!({"type":"content_block_stop","index":1}),
        json!({"type":"content_block_start","index":2,"content_block":{"type":"text","text":"after"}}),
        json!({"type":"content_block_stop","index":2}),
        json!({"type":"message_delta","delta":{"stop_reason":"tool_use"}}),
        json!({"type":"message_stop"}),
    ]);
    let resp = invoke(Messages, true, events).await.unwrap();
    assert_stop(&resp, ModelOutputStopReason::ToolUse);
    assert_eq!(resp.text, "before after");
    assert_eq!(resp.tool_calls[0].arguments, json!({"x":1}));
    let starts: Vec<_> = resp
        .deltas
        .iter()
        .filter_map(|d| match d {
            ModelDeltaKind::BlockStart { block_index, block } => {
                Some((*block_index, block.clone()))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        starts,
        vec![
            (0, StreamBlockStart::Text),
            (
                1,
                StreamBlockStart::ToolUse {
                    tool_call_id: "one".into(),
                    tool_name: "run".into()
                }
            ),
            (2, StreamBlockStart::Text),
        ]
    );
}

#[tokio::test]
async fn premature_tool_data_and_named_sse_errors_are_terminal() {
    let named_error = concat!(
        "event: error\ndata: {\"message\":\"provider overloaded\"}\n\n",
        "data: {\"choices\":[{\"delta\":{\"content\":\"unreachable\"},\"finish_reason\":\"stop\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let err = invoke(Chat, true, named_error).await.unwrap_err();
    assert!(err.message.contains("provider overloaded"));
    let incomplete = sse(&[
        json!({"type":"response.output_item.added","output_index":0,"item":response_item("one",json!(""))}),
        json!({"type":"response.function_call_arguments.delta","output_index":0,"delta":"{}"}),
        json!({"type":"response.completed","response":{"status":"completed"}}),
    ]);
    assert!(invoke(Responses, true, incomplete).await.is_err());
}

#[tokio::test]
async fn an_overload_inside_a_stream_is_transient_like_its_http_status() {
    for (kind, transient) in [("overloaded_error", true), ("api_error", false)] {
        let event = json!({"type":"error","error":{"type":kind,"message":"Overloaded"}});
        let body = format!("event: error\ndata: {event}\n\n");
        let error = invoke(Messages, true, body).await.unwrap_err();
        assert_eq!(error.transient, transient);
    }
}

#[test]
fn only_openai_hosts_get_the_new_chat_output_limit_field() {
    for (base, field, other) in [
        (
            "https://api.openai.com/v1",
            "max_completion_tokens",
            "max_tokens",
        ),
        (
            "https://eu.api.openai.com/v1",
            "max_completion_tokens",
            "max_tokens",
        ),
        (
            "https://example.openai.azure.com/openai/v1",
            "max_completion_tokens",
            "max_tokens",
        ),
        (
            "http://127.0.0.1:8080/v1",
            "max_tokens",
            "max_completion_tokens",
        ),
        (
            "https://api.openai.com.example/v1",
            "max_tokens",
            "max_completion_tokens",
        ),
        (
            "https://notapi.openai.com/v1",
            "max_tokens",
            "max_completion_tokens",
        ),
    ] {
        let connection = ModelConnection {
            api_format: Chat,
            api_variant: ModelApiVariant::Default,
            base_url: base.into(),
            endpoint_path: None,
            auth: None,
            headers: vec![],
            transport: Default::default(),
        };
        let mut req = connection.request("test-model".into(), "question".into());
        req.max_output_tokens = Some(23);
        let body = chat_body(&req);
        assert_eq!(body[field], 23, "{base}");
        assert!(body.get(other).is_none(), "{base}");
    }
}

#[tokio::test]
async fn incomplete_or_cross_choice_fragments_cannot_authorize_calls() {
    let chat = sse(&[
        json!({"choices":[{"index":0,"delta":{"tool_calls":[function("one",json!("{"))]}}]}),
        json!({"choices":[{"index":1,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"}"}}]},"finish_reason":"tool_calls"}]}),
    ]) + "data: [DONE]";
    let responses = sse(&[
        json!({"type":"response.output_item.done","output_index":0,"item":{"type":"function_call","status":"incomplete","call_id":"one","name":"run","arguments":"{}"}}),
        json!({"type":"response.completed","response":{"status":"completed"}}),
    ]);
    let messages = sse(&[
        json!({"type":"message_start","message":{}}),
        json!({"type":"content_block_start","index":0,"content_block":messages_call("one",json!({}))}),
        json!({"type":"message_delta","delta":{"stop_reason":"tool_use"}}),
        json!({"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{}"}}),
        json!({"type":"content_block_stop","index":0}),
        json!({"type":"message_stop"}),
    ]);
    let ollama=json!({"done":true,"done_reason":false,"message":{"tool_calls":[function("one",json!({}))]}}).to_string();
    for (fmt, wire) in [
        (Chat, chat),
        (Responses, responses),
        (Messages, messages),
        (Ollama, ollama),
    ] {
        assert!(invoke(fmt, true, wire).await.is_err(), "{fmt:?}");
    }
}

#[tokio::test]
async fn malformed_utf8_in_tool_arguments_is_not_silently_repaired() {
    let server = MockServer::start().await;
    let mut bytes = chat(
        "tool_calls",
        vec![function("one", json!(r#"{"key":"?"}"#))],
        true,
    )
    .into_bytes();
    let pos = bytes.iter().position(|b| *b == b'?').unwrap();
    bytes[pos] = 0xff;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(bytes, "text/event-stream"))
        .mount(&server)
        .await;
    let err = provider()
        .invoke(request(&server, Chat, true))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::UpstreamUnavailable);
    assert!(err.message.contains("UTF-8"));
}

/// Exercise the normalized decision used by all wire parsers across 192
/// combinations, including malformed and duplicate calls at protected stops.
#[tokio::test]
async fn batch_admission_matrix() {
    use ModelOutputStopReason::{ContentFilter, EndTurn, Error, MaxTokens, Refusal, ToolUse};
    use protocol::{Draft, PendingCall};

    #[derive(Debug, Clone, Copy)]
    enum Batch {
        Empty,
        Complete,
        Invalid,
        Duplicate,
    }

    let server = MockServer::start().await;
    for fmt in [Chat, Messages, Responses, Ollama] {
        let req = request(&server, fmt, true);
        for finish in [EndTurn, ToolUse, MaxTokens, Refusal, ContentFilter, Error] {
            for refusal in [false, true] {
                for batch in [
                    Batch::Empty,
                    Batch::Complete,
                    Batch::Invalid,
                    Batch::Duplicate,
                ] {
                    let mut draft = Draft::default();
                    if refusal {
                        draft.refusal(&json!("declined"));
                    }
                    if !matches!(batch, Batch::Empty) {
                        let args = if matches!(batch, Batch::Invalid) {
                            Value::Null
                        } else {
                            json!({})
                        };
                        *draft.call(0) = PendingCall::new(&json!("id"), &json!("run"), &args);
                    }
                    if matches!(batch, Batch::Duplicate) {
                        *draft.call(1) =
                            PendingCall::new(&json!("id"), &json!("second"), &json!({}));
                    }
                    let expected = match (finish, refusal, batch) {
                        (Error, _, _) => None,
                        (MaxTokens | Refusal | ContentFilter, _, _) => Some(finish),
                        (_, true, _) => Some(Refusal),
                        (EndTurn, false, Batch::Empty) => Some(EndTurn),
                        (ToolUse, false, Batch::Complete) => Some(ToolUse),
                        _ => None,
                    };
                    let result = draft.finish(&req, finish);
                    assert_eq!(
                        result.as_ref().ok().map(|r| r.stop_reason),
                        expected,
                        "{fmt:?} {finish:?} refusal={refusal} {batch:?}"
                    );
                    if let Ok(resp) = result {
                        assert_stop(&resp, expected.unwrap());
                        assert_eq!(
                            resp.tool_calls.len(),
                            usize::from(resp.stop_reason == ToolUse)
                        );
                    }
                }
            }
        }
    }
}

fn connection(server: &MockServer) -> ModelConnection {
    ModelConnection {
        api_format: Chat,
        api_variant: ModelApiVariant::Default,
        base_url: server.uri(),
        endpoint_path: Some("/custom".to_owned()),
        auth: Some(("Authorization".to_owned(), "Bearer first-secret".to_owned())),
        headers: vec![("X-Extra".to_owned(), "extra-secret".to_owned())],
        transport: ModelTransport {
            fallback_auth_header_values: vec!["Bearer next-secret".to_owned()],
            ..Default::default()
        },
    }
}

#[tokio::test]
async fn fallback_keys_are_single_use_per_attempt_and_shared_with_discovery() {
    use wiremock::matchers::{header, path};
    let server = MockServer::start().await;
    for (verb, url, body) in [
        (
            "POST",
            "/custom",
            json!({"choices":[{"finish_reason":"stop","message":{"content":"ok"}}]}),
        ),
        ("GET", "/models", json!({"data":[{"id":"test-model"}]})),
    ] {
        Mock::given(method(verb))
            .and(path(url))
            .and(header("Authorization", "Bearer first-secret"))
            .and(header("X-Extra", "extra-secret"))
            .respond_with(ResponseTemplate::new(401).set_body_string("do not echo first-secret"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method(verb))
            .and(path(url))
            .and(header("Authorization", "Bearer next-secret"))
            .and(header("X-Extra", "extra-secret"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .expect(1)
            .mount(&server)
            .await;
    }
    let conn = connection(&server);
    let req = conn
        .clone()
        .request("test-model".to_owned(), "question".to_owned());
    let printable = format!("{conn:?} {:?} {req:?} {}", req.options, json!(req));
    for secret in ["first-secret", "next-secret", "extra-secret"] {
        assert!(!printable.contains(secret));
    }
    let p = provider();
    p.invoke(req).await.unwrap();
    let available = p.list_models_for(&conn).await.unwrap();
    assert_eq!(available[0].id, "test-model");
    for attempt in server.received_requests().await.unwrap() {
        assert_eq!(attempt.headers.get_all("authorization").iter().count(), 1);
        assert_eq!(attempt.headers.get_all("x-extra").iter().count(), 1);
    }
}

#[tokio::test]
async fn upstream_rejection_only_rotates_credentials_for_explicit_credential_statuses() {
    for status in [400, 401, 402, 403, 404, 429, 500, 529] {
        let server = MockServer::start().await;
        let expected = if (401..=403).contains(&status) { 2 } else { 1 };
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(status)
                    .insert_header("Retry-After", "7")
                    .set_body_string("reflected first-secret"),
            )
            .expect(expected)
            .mount(&server)
            .await;
        let error = provider()
            .invoke(connection(&server).request("test-model".into(), "question".into()))
            .await
            .unwrap_err();
        assert_eq!(error.transient, matches!(status, 429 | 500 | 529));
        assert_eq!(error.retry_after_seconds, error.transient.then_some(7));
        assert!(!error.message.contains("first-secret"));
    }
}

#[tokio::test]
async fn provider_read_and_total_deadlines_are_enforced_without_replaying_work() {
    for (total, idle) in [(Some(90), None), (None, Some(90))] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_secs(3))
                    .set_body_json(
                        json!({"choices":[{"finish_reason":"stop","message":{"content":"late"}}]}),
                    ),
            )
            .expect(1)
            .mount(&server)
            .await;
        let mut conn = connection(&server);
        conn.transport.request_timeout_ms = total;
        conn.transport.idle_timeout_ms = idle;
        let req = conn.request("test-model".to_owned(), "question".to_owned());
        let err = tokio::time::timeout(Duration::from_secs(2), provider().invoke(req))
            .await
            .unwrap()
            .unwrap_err();
        assert!(!err.transient);
    }
}

#[test]
fn only_openrouter_itself_gets_the_model_list_that_checks_the_key() {
    for (base, expected) in [
        ("https://openrouter.ai/api/v1", "/models/user"),
        ("https://eu.openrouter.ai/api/v1", "/models/user"),
        ("https://notopenrouter.ai/api/v1", "/models"),
        ("https://gateway.example/openrouter.ai", "/models"),
    ] {
        assert_eq!(models_path(Chat, base), expected, "{base}");
    }
    assert_eq!(models_path(Ollama, "https://openrouter.ai"), "/api/tags");
}

#[tokio::test]
async fn the_cost_that_openrouter_reports_is_kept_for_every_format() {
    let own = json!({"cost":3.213e-6,"is_byok":false,"cost_details":{"upstream_inference_cost":9}});
    let byok = json!({"cost":0.01,"is_byok":true,"cost_details":{"upstream_inference_cost":0.2}});
    let unknown = json!({"cost":0.01,"is_byok":true});
    for (cost, expected) in [
        (own, Some("0.000003213")),
        (byok, Some("0.21")),
        (unknown, None),
        (json!({"cost":-1}), None),
        (json!({"cost":"1"}), None),
        (json!({}), None),
    ] {
        let usage = |tokens: Value| {
            let mut usage = cost.clone();
            usage
                .as_object_mut()
                .unwrap()
                .extend(tokens.as_object().unwrap().clone());
            usage
        };
        let chat = usage(json!({"prompt_tokens":10,"completion_tokens":5}));
        let tokens = usage(json!({"input_tokens":10,"output_tokens":5}));
        let done = json!({"status":"completed","output_text":"ok","usage":tokens});
        let text = json!([{"type":"text","text":"ok"}]);
        let cases = [
            (Chat, false, json!({"choices":[{"finish_reason":"stop","message":{"content":"ok"}}],"usage":chat}).to_string()),
            (Chat, true, sse(&[
                json!({"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}]}),
                json!({"choices":[],"usage":chat}),
            ]) + "data: [DONE]\n\n"),
            (Responses, false, done.to_string()),
            (Responses, true, sse(&[json!({"type":"response.completed","response":done})])),
            (Messages, false, json!({"stop_reason":"end_turn","content":text,"usage":tokens}).to_string()),
            (Messages, true, sse(&[
                json!({"type":"message_start","message":{"usage":{"input_tokens":10}}}),
                json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":"ok"}}),
                json!({"type":"content_block_stop","index":0}),
                json!({"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":tokens}),
                json!({"type":"message_stop"}),
            ])),
        ];
        for (format, stream, body) in cases {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200).set_body_string(body))
                .mount(&server)
                .await;
            let mut req = request(&server, format, stream);
            // Another server may use the same field for something else.
            let other = provider().invoke(req.clone()).await.unwrap();
            assert_eq!(other.usage.reported_usd, None);
            req.api_variant = ModelApiVariant::Openrouter;
            let reply = provider().invoke(req).await.unwrap();
            assert_eq!(reply.usage.output_tokens_total, 5);
            let reported = reply
                .usage
                .reported_usd
                .map(|usd| usd.normalize().to_string());
            assert_eq!(reported.as_deref(), expected, "{format:?} {stream} {cost}");
        }
    }
}
