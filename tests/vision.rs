//! Сквозные сценарии чтения изображений через rcode exec --json.
//! Локальный HTTP-сервер различает читателя и основную модель по полю model.
mod support;

use rcode::config::{Settings, write_private_json};
use serde_json::{Value, json};
use std::process::Output;
use support::{Response, Server, text_reply};

fn models_catalog() -> Response {
    Response::json(
        200,
        json!({"data": [
            {"id": "fixture-model", "name": "Fixture text model",
             "architecture": {"input_modalities": ["text"]}},
            {"id": "vision-reader-model", "name": "Fixture vision model",
             "architecture": {"input_modalities": ["text", "image"]}}
        ]}),
    )
}

const API_KEY: &str = "vision-fixture-key-0001";

// 1×1 PNG (67 байт), корректно разбирается images.rs.
const PNG_1X1: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
    0x42, 0x60, 0x82,
];

struct Sandbox {
    _tmp: tempfile::TempDir,
    project: std::path::PathBuf,
    state: std::path::PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        std::fs::create_dir_all(root.join("home")).unwrap();
        std::fs::create_dir_all(root.join("state")).unwrap();
        std::fs::create_dir_all(root.join("project")).unwrap();
        Self {
            state: root.join("state"),
            project: root.join("project"),
            _tmp: tmp,
        }
    }

    fn exec(&self, server: &Server, prompt: &str) -> Output {
        self.exec_with(
            &[
                "--provider",
                "openrouter",
                "--base-url",
                &server.base(),
                "--model",
                "fixture-model",
            ],
            prompt,
        )
    }

    fn exec_with(&self, args: &[&str], prompt: &str) -> Output {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_rcode"));
        command.env_clear();
        for name in ["PATH", "TMPDIR", "SYSTEMROOT"] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        command
            .env("HOME", self._tmp.path().join("home"))
            .env("USERPROFILE", self._tmp.path().join("home"))
            .env("RCODE_HOME", &self.state)
            .env("RCODE_CUSTOM_API_KEY", API_KEY)
            .current_dir(&self.project)
            .args(args)
            .args(["--json", "exec", prompt])
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap()
    }
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn events(output: &Output) -> Vec<Value> {
    stdout_text(output)
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

fn configure(sandbox: &Sandbox, base: &str, vision: Option<(&str, &str)>) {
    let mut config = json!({
        "version": 1,
        "active": "custom",
        "providers": {
            "custom": {"kind": "custom", "model": "fixture-model", "base_url": base},
            "openrouter": {"kind": "openrouter", "model": "fixture-model", "base_url": base}
        }
    });
    if let Some((provider, model)) = vision {
        config["vision"] = json!({"provider": provider, "model": model});
    }
    write_private_json(&sandbox.state.join("config.json"), &config).unwrap();
    let credentials =
        json!({"version": 1, "providers": {"custom": API_KEY, "openrouter": API_KEY}});
    write_private_json(&sandbox.state.join("credentials.json"), &credentials).unwrap();
}

fn png_in(sandbox: &Sandbox) -> String {
    let path = sandbox.project.join("screen.png");
    std::fs::write(&path, PNG_1X1).unwrap();
    path.display().to_string()
}

fn no_reply() -> Response {
    Response::sse(&[json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})])
}

/// Один fixture-сервер обслуживает и читателя, и основную модель: запрос
/// читателя несёт изображения и model=vision-reader-model, ответ — расшифровка;
/// основной запрос текстовый, images пустые, модель — fixture-model.
#[test]
fn reader_describes_images_for_a_text_only_model() {
    let main = Server::start(|request, _index| {
        if !request.is_generation() {
            if request.path.ends_with("/models") {
                return models_catalog();
            }
            return no_reply();
        }
        let body = request.json();
        let user = body["messages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|message| message["role"] == "user")
            .cloned()
            .unwrap_or(Value::Null);
        let has_images = user["content"]
            .as_array()
            .is_some_and(|parts| parts.iter().any(|part| part["type"] == "image_url"));
        if has_images {
            assert_eq!(body["model"], "vision-reader-model", "запрос читателя");
            let parts = user["content"].as_array().unwrap();
            let text = parts[0]["text"].as_str().unwrap();
            assert!(text.starts_with("Перепиши дословно весь текст"), "{text}");
            assert!(text.contains("Что на скрине"), "вопрос доходит: {text}");
            let images: Vec<_> = parts
                .iter()
                .filter(|part| part["type"] == "image_url")
                .collect();
            assert_eq!(images.len(), 1);
            assert!(
                images[0]["image_url"]["url"]
                    .as_str()
                    .unwrap()
                    .starts_with("data:image/png;base64,")
            );
            text_reply("СКРИН: Подтверждение действия — Отклонить или Разрешить")
        } else {
            assert_eq!(body["model"], "fixture-model");
            text_reply("Ответ готов")
        }
    });
    let sandbox = Sandbox::new();
    configure(
        &sandbox,
        &main.base(),
        Some(("openrouter", "vision-reader-model")),
    );
    let png = png_in(&sandbox);
    let output = sandbox.exec(&main, &format!("Что на скрине? {png}"));
    let text = stdout_text(&output);
    assert!(output.status.success(), "{text}");
    let vision = events(&output)
        .into_iter()
        .find(|event| event["type"] == "vision")
        .expect("нет события vision");
    assert_eq!(vision["provider"], "openrouter");
    assert_eq!(vision["model"], "vision-reader-model");
    assert_eq!(vision["images"], 1);
    assert!(
        events(&output).iter().any(|event| {
            event["type"] == "text" && event["text"].as_str().unwrap().contains("Ответ готов")
        }),
        "{text}"
    );
}

#[test]
fn unconfigured_vision_reports_the_vision_command() {
    let main = Server::start(|request, _index| {
        if !request.is_generation() {
            if request.path.ends_with("/models") {
                return models_catalog();
            }
            return no_reply();
        }
        let body = request.json();
        if body["messages"].as_array().unwrap().iter().any(|message| {
            message["role"] == "user"
                && message["images"]
                    .as_array()
                    .is_some_and(|images| !images.is_empty())
        }) {
            panic!("текст-only модель не должна получать изображения: {body}");
        }
        text_reply("Ответ готов")
    });
    let sandbox = Sandbox::new();
    configure(&sandbox, &main.base(), None);
    let png = png_in(&sandbox);
    let output = sandbox.exec(&main, &format!("Что на скрине? {png}"));
    let text = stdout_text(&output);
    assert!(
        !output.status.success(),
        "без настроенного читателя ход не должен тихо продолжаться: {text}"
    );
    assert!(
        text.contains("/vision"),
        "ошибка должна подсказывать /vision: {text}"
    );
}

fn reader_server(reply: impl Fn(usize) -> Response + Send + Sync + 'static) -> Server {
    Server::start(move |request, index| {
        if request.path.ends_with("/models") {
            return models_catalog();
        }
        if !request.is_generation() {
            return no_reply();
        }
        if request.json()["model"] == "vision-reader-model" {
            reply(index)
        } else {
            text_reply("Готово")
        }
    })
}

fn run_batch(server: &Server, count: usize) -> (Output, Vec<String>) {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use image::{ExtendedColorType, ImageEncoder, codecs::png::PngEncoder};

    let sandbox = Sandbox::new();
    configure(
        &sandbox,
        &server.base(),
        Some(("openrouter", "vision-reader-model")),
    );
    let mut prompt = String::from("Что на скринах?");
    let mut urls = Vec::new();
    for i in 1..=count {
        let mut bytes = Vec::new();
        PngEncoder::new(&mut bytes)
            .write_image(&[i as u8], 1, 1, ExtendedColorType::L8)
            .unwrap();
        let name = format!("image{i}.png");
        std::fs::write(sandbox.project.join(&name), &bytes).unwrap();
        prompt.push_str(&format!(" {name}"));
        urls.push(format!("data:image/png;base64,{}", STANDARD.encode(bytes)));
    }
    (sandbox.exec(server, &prompt), urls)
}

fn last_user_content(body: &Value) -> &Value {
    &body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .rev()
        .find(|message| message["role"] == "user")
        .unwrap()["content"]
}

#[test]
fn reader_processes_multiple_images_one_by_one() {
    let server = reader_server(|i| text_reply(&format!("Текст {} {API_KEY}", i + 1)));
    let (output, urls) = run_batch(&server, 2);
    assert!(output.status.success(), "{}", stdout_text(&output));
    let calls = server.generations();
    assert_eq!(calls.len(), 3);
    for (call, expected) in calls[..2].iter().zip(urls) {
        let body = call.json();
        assert_eq!(body["model"], "vision-reader-model");
        let parts = last_user_content(&body).as_array().unwrap();
        assert!(
            parts[0]["text"]
                .as_str()
                .unwrap()
                .contains("Что на скринах?")
        );
        let images: Vec<_> = parts.iter().filter(|p| p["type"] == "image_url").collect();
        assert_eq!(images.len(), 1);
        assert_eq!(images[0]["image_url"]["url"], expected);
    }
    let body = calls[2].json();
    assert_eq!(body["model"], "fixture-model");
    let text = last_user_content(&body).as_str().unwrap();
    assert!(!text.contains(API_KEY));
    let sections: Vec<_> = text.split("### Изображение ").collect();
    assert_eq!(sections.len(), 3, "{text}");
    assert!(sections[0].contains("Что на скринах?"));
    for (index, section) in sections[1..].iter().enumerate() {
        let n = index + 1;
        assert!(
            section.starts_with(&format!("{n}: image{n}.png (")),
            "{text}"
        );
        assert!(section.contains(&format!("Текст {n}")), "{text}");
    }
    assert!(
        events(&output)
            .iter()
            .any(|e| e["type"] == "vision" && e["images"] == 2)
    );
}

fn assert_reader_failure(server: &Server, count: usize, failed: usize, reason: &str) {
    let (output, _) = run_batch(server, count);
    let text = stdout_text(&output);
    assert!(!output.status.success(), "{text}");
    assert!(
        text.contains(reason) && text.contains(&format!("{failed}/{count}")),
        "{text}"
    );
    assert!(!events(&output).iter().any(|e| e["type"] == "vision"));
    let calls = server.generations();
    assert_eq!(calls.len(), failed);
    assert!(
        calls
            .iter()
            .all(|call| call.json()["model"] == "vision-reader-model")
    );
}

#[test]
fn empty_transcription_stops_before_main_model() {
    assert_reader_failure(&reader_server(|_| text_reply("")), 1, 1, "пустой ответ");
    let server = reader_server(|i| text_reply(if i == 0 { "Начало" } else { " \n " }));
    assert_reader_failure(&server, 3, 2, "пустой ответ");
}

#[test]
fn truncated_transcription_identifies_failed_image() {
    let server = reader_server(|i| {
        if i == 0 {
            return text_reply("Начало");
        }
        Response::sse(&[
            json!({"choices":[{"index":0,"delta":{"content":"Часть"},"finish_reason":"length"}]}),
        ])
    });
    assert_reader_failure(&server, 3, 2, "лимитом токенов");
}

#[test]
fn cumulative_overflow_stops_before_next_image() {
    let server =
        reader_server(|_| text_reply(&"я".repeat(rcode::state::AUTO_COMPACT_THRESHOLD / 2)));
    assert_reader_failure(&server, 3, 2, "контекст");
}

#[test]
fn local_text_model_budgets_transcriptions_instead_of_image_tokens() {
    use rcode::local::{LocalRuntime, profile_settings};
    let server = reader_server(|i| text_reply(&format!("Строка {}", i + 1)));
    let sandbox = Sandbox::new();
    let mut main = profile_settings(
        "main",
        &server.base(),
        LocalRuntime::OpenAi,
        "fixture-model",
    );
    main.local.as_mut().unwrap().context_tokens = 24576;
    let mut reader = profile_settings(
        "reader",
        &server.base(),
        LocalRuntime::OpenAi,
        "vision-reader-model",
    );
    reader.local.as_mut().unwrap().vision = true;
    let mut config = Settings::default();
    config.remember_provider(&reader);
    config.remember_provider(&main);
    config.vision.provider = Some("local".into());
    config.vision.model = Some("reader".into());
    write_private_json(&sandbox.state.join("config.json"), &config).unwrap();
    let mut prompt = String::from("Проверь");
    for i in 1..=10 {
        let name = format!("screen{i}.png");
        std::fs::write(sandbox.project.join(&name), PNG_1X1).unwrap();
        prompt.push_str(&format!(" {name}"));
    }
    let output = sandbox.exec_with(&["--provider", "local"], &prompt);
    assert!(
        output.status.success(),
        "{} {}",
        stdout_text(&output),
        String::from_utf8_lossy(&output.stderr)
    );
    let calls = server.generations();
    assert_eq!(calls.len(), 11);
    let body = calls[10].json();
    assert_eq!(body["model"], "fixture-model");
    assert!(
        last_user_content(&body)
            .as_str()
            .unwrap()
            .ends_with("Строка 10")
    );
}
