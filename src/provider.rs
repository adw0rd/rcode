//! Provider-specific wire formats stay here; sessions contain only the common protocol.
use crate::{
    balance::{BalanceReport, TokenBalance},
    config::{Effort, ProviderKind, ProviderSettings},
    protocol::{
        Completion, FailureKind, FunctionCall, Message, ModelInfo, ProviderFailure, ProviderMeta,
        ToolCall, ToolDefinition, Usage,
    },
};
use anyhow::Result;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use futures_util::StreamExt;
use reqwest::{
    Client, Method, Request, Response, Url,
    header::{AUTHORIZATION, HeaderValue},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Semaphore;

const MAX_BODY: usize = 8 * 1024 * 1024;
const MAX_CALLS: usize = 128;
const MAX_RETRIES: usize = 2;

enum RequestPayload<'a> {
    Json(&'a Value),
    Multipart(&'a [u8], &'a str),
}

#[derive(Clone)]
pub struct ProviderClient {
    settings: ProviderSettings,
    client: Client,
    loopback_client: Client,
    gigachat_client: Option<Client>,
    base: Url,
    auth_url: Option<Url>,
    /// `None` only for a local profile without a key: no Authorization header.
    credential: Option<String>,
    token: Arc<Mutex<Option<AccessToken>>>,
    token_refresh: Arc<tokio::sync::Mutex<()>>,
    generation_slots: Arc<Semaphore>,
    loopback_gate: Option<Arc<crate::local_runtime::PortGate>>,
    _local_port_lease: Option<Arc<crate::local_runtime::LocalPortLease>>,
    image_uploads: Arc<tokio::sync::Mutex<BTreeMap<String, String>>>,
    credits_forbidden: Arc<AtomicBool>,
    /// Local servers only: pinned loopback client and state shared by clones.
    local: Option<LocalConnection>,
    /// SHA-256 digest of the loaded custom PEM CA bundle (if `settings.ca_file` was set).
    ca_bundle_sha256: Option<[u8; 32]>,
    /// Optional shared host secret pool updated the instant an OAuth token is minted.
    secret_sink: Option<Arc<Mutex<Vec<String>>>>,
    /// Per-instance partial usage slot surviving mid-SSE cancellation or timeout.
    last_stream_usage: PerCallUsage,
}

#[derive(Clone, Default)]
pub(crate) struct PartialCallState {
    pub(crate) usage: Arc<Mutex<Option<Usage>>>,
    pub(crate) chat_responded: Arc<AtomicBool>,
}

impl PartialCallState {
    pub(crate) fn clear(&self) {
        *lock(&self.usage) = None;
        self.chat_responded.store(false, Ordering::Release);
    }

    pub(crate) fn take(&self) -> (Option<Usage>, bool) {
        let u = lock(&self.usage).take();
        let responded = self.chat_responded.swap(false, Ordering::AcqRel);
        (u, responded)
    }
}

#[derive(Default)]
struct PerCallUsage(PartialCallState);

impl Clone for PerCallUsage {
    fn clone(&self) -> Self {
        Self::default()
    }
}

#[derive(Clone)]
struct LocalConnection {
    client: Client,
    runtime_context: Arc<Mutex<Option<u32>>>,
    calibration: Arc<Mutex<f64>>,
    /// Context probes made by this connection and its clones (bounded).
    probes: Arc<std::sync::atomic::AtomicUsize>,
    /// A smaller server context is reported once per connection.
    context_warned: Arc<AtomicBool>,
}
#[derive(Clone)]
struct AccessToken {
    value: String,
    expires_at_secs: u64,
}

impl ProviderClient {
    pub fn new(settings: ProviderSettings, credential: String) -> Result<Self> {
        Self::connect(settings, Some(credential))
    }

    /// Cloud providers require a key. A local profile may connect without
    /// one; then no Authorization header is ever sent.
    pub fn connect(settings: ProviderSettings, credential: Option<String>) -> Result<Self> {
        settings.validate_effort()?;
        let is_local = settings.kind == ProviderKind::Local;
        let default = match settings.kind {
            ProviderKind::Yandex => "https://ai.api.cloud.yandex.net/v1",
            ProviderKind::GigaChat => "https://api.giga.chat/v1",
            ProviderKind::OpenRouter => "https://openrouter.ai/api/v1",
            ProviderKind::Custom | ProviderKind::Local => "",
        };
        if is_local {
            crate::local::validate_local_endpoint(settings.base_url.as_deref().unwrap_or(default))
                .map_err(|error| protocol(&error.to_string()))?;
        }
        let base = checked_url(settings.base_url.as_deref().unwrap_or(default))?;
        if is_local {
            let Some(local) = settings.local.as_ref() else {
                return Err(protocol("Профиль local повреждён: нет параметров local"));
            };
            if local.thinking.is_some() && local.runtime == crate::local::LocalRuntime::Ollama {
                return Err(protocol(
                    "Для ollama rcode не передаёт управление thinking; настройте модель на сервере",
                ));
            }
        }
        let credential = if is_local {
            credential.filter(|key| !key.trim().is_empty())
        } else {
            credential
        };
        let auth_url = if settings.kind == ProviderKind::GigaChat {
            Some(checked_url(settings.auth_url.as_deref().unwrap_or(
                "https://ngw.devices.sberbank.ru:9443/api/v2/oauth",
            ))?)
        } else {
            None
        };
        if !is_local
            && credential
                .as_deref()
                .is_none_or(|key| key.trim().is_empty())
        {
            return Err(fail(FailureKind::Auth, None, "Не задан ключ провайдера"));
        }
        if credential
            .as_deref()
            .is_some_and(|key| key.contains(['\r', '\n']))
        {
            return Err(fail(
                FailureKind::Auth,
                None,
                "Недопустимый формат ключа провайдера",
            ));
        }
        // A new local profile lists its server's models before one is chosen;
        // a generation without a model is refused in `model()`.
        if (settings.model.trim().is_empty() && !is_local)
            || settings.max_output_tokens == 0
            || settings.request_timeout_secs == 0
            || settings.idle_timeout_secs == 0
        {
            return Err(fail(
                FailureKind::Protocol,
                None,
                "Модель, лимит токенов, request timeout и idle timeout должны быть заданы",
            ));
        }
        let mut builder = client_builder();
        let mut loopback_builder = client_builder().no_proxy();
        let mut local_builder = is_local.then(local_client_builder);
        let mut ca_bundle_sha256: Option<[u8; 32]> = None;
        if let Some(path) = &settings.ca_file {
            if !path.is_absolute() {
                return Err(fail(
                    FailureKind::Protocol,
                    None,
                    "Путь ca_file в конфигурации или сессии должен быть абсолютным; пересохраните подключение с --ca-file",
                ));
            }
            let pem = crate::model_route::read_regular_ca_bytes(path).ok_or_else(|| {
                fail(
                    FailureKind::Transport,
                    None,
                    "Не удалось прочитать CA-файл (ожидается обычный файл до 4 МиБ)",
                )
            })?;
            {
                use sha2::{Digest, Sha256};
                ca_bundle_sha256 = Some(Sha256::digest(&pem).into());
            }
            let certificates = reqwest::Certificate::from_pem_bundle(&pem).map_err(|_| {
                fail(
                    FailureKind::Transport,
                    None,
                    "CA-файл не содержит корректные PEM-сертификаты",
                )
            })?;
            if certificates.is_empty() {
                return Err(fail(FailureKind::Transport, None, "CA-файл пуст"));
            }
            for certificate in certificates {
                builder = builder.add_root_certificate(certificate.clone());
                local_builder =
                    local_builder.map(|local| local.add_root_certificate(certificate.clone()));
                loopback_builder = loopback_builder.add_root_certificate(certificate);
            }
        }
        let client = builder.build().map_err(|_| {
            fail(
                FailureKind::Transport,
                None,
                "Не удалось создать HTTPS-клиент",
            )
        })?;
        let loopback_client = loopback_builder
            .build()
            .map_err(|_| transport("Не удалось создать локальный HTTPS-клиент"))?;
        let local = local_builder
            .map(|builder| {
                builder
                    .build()
                    .map(|client| LocalConnection {
                        client,
                        runtime_context: Default::default(),
                        calibration: Arc::new(Mutex::new(1.0)),
                        probes: Default::default(),
                        context_warned: Default::default(),
                    })
                    .map_err(|_| transport("Не удалось создать клиент локального сервера"))
            })
            .transpose()?;
        let generation_slots = if is_local {
            crate::local_runtime::generation_slot(&base)
        } else {
            Arc::new(Semaphore::new(if settings.kind == ProviderKind::Yandex {
                2
            } else {
                4
            }))
        };
        let (loopback_gate, _local_port_lease) =
            if is_local || crate::model_route::is_loopback_route(&settings) {
                let (gate, lease) = crate::local_runtime::port_gate(&base, is_local);
                (Some(gate), lease)
            } else {
                (None, None)
            };
        Ok(Self {
            settings,
            client,
            loopback_client,
            gigachat_client: None,
            base,
            auth_url,
            credential,
            token: Default::default(),
            token_refresh: Default::default(),
            generation_slots,
            loopback_gate,
            _local_port_lease,
            image_uploads: Default::default(),
            credits_forbidden: Default::default(),
            local,
            ca_bundle_sha256,
            secret_sink: None,
            last_stream_usage: Default::default(),
        })
    }

    pub(crate) fn take_partial_usage(&self) -> Option<Usage> {
        self.last_stream_usage.0.take().0
    }

    pub(crate) fn take_partial_call(&self) -> (Option<Usage>, bool) {
        self.last_stream_usage.0.take()
    }

    pub(crate) fn isolate_partial_usage(&mut self) -> PartialCallState {
        let shared = PartialCallState::default();
        self.last_stream_usage = PerCallUsage(shared.clone());
        shared
    }

    pub(crate) fn bind_secret_sink(&mut self, sink: Arc<Mutex<Vec<String>>>) {
        self.secret_sink = Some(sink);
    }

    pub(crate) fn ca_bundle_sha256_hex(&self) -> Option<String> {
        self.ca_bundle_sha256
            .map(|digest| digest.iter().map(|b| format!("{b:02x}")).collect())
    }

    pub(crate) fn ca_bundle_matches_disk(&self) -> bool {
        let Some(ref path) = self.settings.ca_file else {
            return self.ca_bundle_sha256.is_none();
        };
        let Some(pem) = crate::model_route::read_regular_ca_bytes(path) else {
            return false;
        };
        use sha2::{Digest, Sha256};
        let current: [u8; 32] = Sha256::digest(&pem).into();
        self.ca_bundle_sha256 == Some(current)
    }

    pub(crate) fn share_oauth_state_from(&mut self, peer: &Self) -> bool {
        let same_ca = self
            .settings
            .ca_file
            .as_ref()
            .is_none_or(|p| p.is_absolute())
            && peer
                .settings
                .ca_file
                .as_ref()
                .is_none_or(|p| p.is_absolute())
            && self
                .settings
                .ca_file
                .as_deref()
                .map(crate::model_route::normalize_ca_path)
                == peer
                    .settings
                    .ca_file
                    .as_deref()
                    .map(crate::model_route::normalize_ca_path);
        if self.settings.kind == ProviderKind::GigaChat
            && peer.settings.kind == ProviderKind::GigaChat
            && self.credential == peer.credential
            && self.auth_url == peer.auth_url
            && self.settings.scope == peer.settings.scope
            && same_ca
            && self.ca_bundle_sha256 == peer.ca_bundle_sha256
        {
            self.token = peer.token.clone();
            self.token_refresh = peer.token_refresh.clone();
            true
        } else {
            false
        }
    }

    /// Shares the generation concurrency semaphore (and OAuth token state when credentials match)
    /// across multiple routed cloud models targeting the exact same connection. For identical
    /// local loopback routes, propagates already-probed `runtime_context` and `calibration`.
    pub(crate) fn share_connection_state_from(&mut self, peer: &Self) {
        if !self.is_local() && !peer.is_local() {
            self.generation_slots = peer.generation_slots.clone();
        } else if let (Some(self_local), Some(peer_local)) = (&self.local, &peer.local)
            && crate::model_route::RouteIdentity::same_as(&self.settings, &peer.settings)
        {
            if !Arc::ptr_eq(&self_local.runtime_context, &peer_local.runtime_context) {
                let peer_ctx = { *lock(&peer_local.runtime_context) };
                if let Some(ctx) = peer_ctx {
                    let mut dst = lock(&self_local.runtime_context);
                    *dst = Some(dst.map_or(ctx, |cur| cur.min(ctx)));
                }
            }
            if !Arc::ptr_eq(&self_local.calibration, &peer_local.calibration) {
                let peer_cal = { *lock(&peer_local.calibration) };
                let mut dst_cal = lock(&self_local.calibration);
                if peer_cal > *dst_cal {
                    *dst_cal = peer_cal;
                }
            }
        }
        let _ = self.share_oauth_state_from(peer);
    }

    #[cfg(test)]
    pub(crate) fn shares_generation_slots_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.generation_slots, &other.generation_slots)
    }

    #[cfg(test)]
    pub(crate) fn shares_oauth_cache_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.token, &other.token)
            && Arc::ptr_eq(&self.token_refresh, &other.token_refresh)
    }

    pub fn settings(&self) -> &ProviderSettings {
        &self.settings
    }

    pub(crate) fn credential_matches(&self, candidate: Option<&str>) -> bool {
        let normalized = if self.is_local() {
            candidate.filter(|key| !key.trim().is_empty())
        } else {
            candidate
        };
        self.credential.as_deref() == normalized
    }

    /// Host-only redaction values for this client; never serialize or send to tools.
    pub(crate) fn redaction_secrets(&self) -> Vec<String> {
        let mut values = Vec::new();
        if let Some(credential) = &self.credential {
            values.push(credential.clone());
        }
        if let Some(token) = &*lock(&self.token) {
            values.push(token.value.clone());
        }
        values
    }

    /// Does the target model accept image inputs: local profiles declare it
    /// with `--vision`; for OpenRouter the catalog publishes input
    /// modalities, other cloud providers are assumed to accept images (the
    /// historical behavior). A failed catalog request never blocks the turn.
    pub(crate) async fn declares_images(&mut self) -> bool {
        if self.is_local() {
            return self
                .settings
                .local
                .as_ref()
                .is_some_and(|local| local.vision);
        }
        // Живая проверка 2026-11-02: Yandex AI Studio молча отбрасывает
        // изображения (prompt_tokens не учитывают картинку, модели отвечают
        // «не могу видеть изображения»); сигнал от каталога недоступен.
        if self.settings.kind == ProviderKind::Yandex {
            return false;
        }
        if self.settings.kind != ProviderKind::OpenRouter {
            return true;
        }
        match self.models().await {
            Ok(models) => {
                if let Some(info) = models.iter().find(|model| model.id == self.settings.model) {
                    return info.supports_images != Some(false);
                }
                true
            }
            Err(_) => true,
        }
    }

    pub fn is_local(&self) -> bool {
        self.local.is_some()
    }

    pub(crate) fn local_budget_snapshot(&self) -> Option<(Option<u32>, f64)> {
        let local = self.local.as_ref()?;
        let known_ctx = *local
            .runtime_context
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cal = *local.calibration.lock().unwrap_or_else(|e| e.into_inner());
        Some((known_ctx, cal))
    }

    pub(crate) fn restore_local_budget_snapshot(&self, (known_ctx, cal): (Option<u32>, f64)) {
        if let Some(dst) = &self.local {
            if let Some(ctx) = known_ctx {
                let mut guard = dst
                    .runtime_context
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                *guard = Some(guard.map_or(ctx, |existing| existing.min(ctx)));
            }
            let mut cal_guard = dst.calibration.lock().unwrap_or_else(|e| e.into_inner());
            *cal_guard = cal_guard.max(cal);
        }
    }

    #[cfg(test)]
    pub(crate) fn copy_local_budget_from(&self, source: &Self) {
        if let Some(snapshot) = source.local_budget_snapshot() {
            self.restore_local_budget_snapshot(snapshot);
        }
    }

    /// Reads the server context before the first request and once more after
    /// the first answer (Ollama reports a model only once it is loaded). Returns
    /// a one-time warning when the server context is smaller than the profile.
    pub async fn refresh_local_context(&self) -> Option<String> {
        const MAX_PROBES: usize = 2;
        let local = self.local.as_ref()?;
        // /health is specific to mlx_vlm. Only probe it during setup or
        // explicit diagnostics, never on a regular MLX generation path.
        let runtime = self.settings.local.as_ref()?.runtime;
        if runtime == crate::local::LocalRuntime::Mlx {
            return None;
        }
        crate::local_runtime::context_probe_path(runtime)?;
        if lock(&local.runtime_context).is_some()
            || local.probes.fetch_add(1, Ordering::SeqCst) >= MAX_PROBES
        {
            return None;
        }
        let context = self.probe_local_context().await?;
        let profile = self.settings.local.as_ref()?.context_tokens;
        (context < profile && !local.context_warned.swap(true, Ordering::SeqCst)).then(|| {
            format!(
                "Сервер сообщил контекст {context} токенов — меньше, чем в профиле ({profile}). rcode считает бюджет по {context} и не меняет настройки сервера; при необходимости увеличьте контекст на стороне сервера."
            )
        })
    }

    /// Reads the context loaded by a local server (llama.cpp `/props`, Ollama
    /// `/api/ps`, mlx_vlm `/health`) with a short deadline. `None` when unknown; never retried
    /// and never changes server settings.
    pub async fn probe_local_context(&self) -> Option<u32> {
        let local = self.local.as_ref()?;
        let runtime = self.settings.local.as_ref()?.runtime;
        let url = crate::local_runtime::origin(
            &self.base,
            crate::local_runtime::context_probe_path(runtime)?,
        );
        let mut request = local
            .client
            .get(url)
            .header(reqwest::header::ACCEPT, "application/json");
        if let Some(key) = &self.credential {
            request = request.header(
                AUTHORIZATION,
                sensitive_header(&format!("Bearer {key}")).ok()?,
            );
        }
        let deadline = crate::local_runtime::PROBE_DEADLINE;
        let value = tokio::time::timeout(deadline, async {
            let response = request.send().await.ok()?;
            if !response.status().is_success() {
                return None;
            }
            read_json(response, deadline).await.ok()
        })
        .await
        .ok()
        .flatten()?;
        let context = crate::local_runtime::parse_context(runtime, &value, &self.settings.model);
        if context.is_some() {
            *lock(&local.runtime_context) = context;
        }
        context
    }

    /// Context budget for this connection; cloud providers keep characters.
    pub fn context_budget(&self, overhead: usize) -> crate::context::ContextBudget {
        let (runtime, calibration) = self.local.as_ref().map_or((None, 1.0), |local| {
            (*lock(&local.runtime_context), *lock(&local.calibration))
        });
        crate::context::ContextBudget::for_provider(&self.settings, runtime, calibration, overhead)
    }

    /// Calibrates later local estimates from the prompt tokens a server reported.
    pub fn observe_prompt_tokens(&self, estimated: usize, observed: u64) {
        if let Some(local) = &self.local {
            let mut calibration = lock(&local.calibration);
            *calibration = crate::context::calibrated(*calibration, estimated, observed);
        }
    }

    pub async fn balance(&mut self) -> Result<BalanceReport> {
        let mut report = BalanceReport::empty(self.settings.kind);
        match self.settings.kind {
            ProviderKind::OpenRouter => {
                #[derive(serde::Deserialize)]
                struct Key { limit: Option<f64>, limit_remaining: Option<f64>, usage: f64 }
                #[derive(serde::Deserialize)]
                struct Credits { total_credits: f64, total_usage: f64 }
                let response = self.authorized_request(Method::GET, "key", None).await?;
                let value = read_json(response, self.idle()).await?;
                let key: Key = serde_json::from_value(value["data"].clone()).map_err(|_|protocol("API ключа не вернул корректные данные о лимите и расходе"))?;
                if value["data"].get("limit").is_none() || value["data"].get("limit_remaining").is_none() {
                    return Err(protocol("API ключа не сообщил, задан ли лимит"));
                }
                report.key_remaining_usd = key.limit_remaining;
                report.key_limit_usd = key.limit;
                report.key_usage_usd = Some(key.usage);
                if !self.credits_forbidden.load(Ordering::Relaxed) {
                    match self.authorized_request(Method::GET, "credits", None).await {
                        Ok(response) => {
                            let value=read_json(response,self.idle()).await?;
                            let credits: Credits=serde_json::from_value(value["data"].clone()).map_err(|_|protocol("API баланса не вернул total_credits и total_usage"))?;
                            let remaining=credits.total_credits-credits.total_usage;
                            if !remaining.is_finite() { return Err(protocol("API вернул некорректный баланс")); }
                            report.remaining_usd=Some(remaining);
                        },
                        Err(error) if error.downcast_ref::<ProviderFailure>().is_some_and(|e|matches!(e.status,Some(401|403))) => {
                            self.credits_forbidden.store(true,Ordering::Relaxed);
                        },
                        Err(error) => return Err(error),
                    }
                }
                if self.credits_forbidden.load(Ordering::Relaxed) {
                    report.note=Some("API не разрешил посмотреть баланс счёта этим ключом; может потребоваться отдельный management key. Лимит ключа не является балансом счёта.".into());
                }
            },
            ProviderKind::GigaChat => {
                match self.authorized_request(Method::GET,"balance",None).await {
                    Ok(response) => {
                        let value=read_json(response,self.idle()).await?;
                        report.token_balances=serde_json::from_value::<Vec<TokenBalance>>(value["balance"].clone()).map_err(|_|protocol("API баланса не вернул корректные остатки токенов"))?;
                        if report.token_balances.len()>128 || report.token_balances.iter().any(|p|p.usage.is_empty() || p.usage.len()>128) { return Err(protocol("API баланса вернул некорректный список пакетов")); }
                        report.note=Some("Остатки оплаченных пакетов в токенах; денежный баланс API не сообщает.".into());
                    },
                    Err(error) if error.downcast_ref::<ProviderFailure>().is_some_and(|e|matches!(e.status,Some(403..=405))) => report.note=Some("Баланс токенов недоступен этому ключу или тарифу. При pay-as-you-go GigaChat не предоставляет этот API.".into()),
                    Err(error) => return Err(error),
                }
            },
            ProviderKind::Yandex => report.note=Some("Ключ AI Studio не даёт доступ к балансу Yandex Cloud Billing. Для Billing API нужна отдельная IAM-авторизация; баланс доступен в кабинете.".into()),
            ProviderKind::Custom => report.note=Some("У OpenAI-совместимого API нет стандартного метода баланса. Проверьте кабинет своего провайдера.".into()),
            ProviderKind::Local => report.note=Some("Локальный сервер: баланс не применяется.".into()),
        }
        report.checked_at = epoch_seconds();
        Ok(report)
    }

    pub async fn complete(
        &mut self,
        messages: &[Message],
        tools: &[ToolDefinition],
        emit: &mut (dyn FnMut(&str) + Send),
    ) -> Result<Completion> {
        self.last_stream_usage.0.clear();
        // Clones share the allowance. Keep it through the complete SSE/JSON body,
        // including retries; reading only headers does not finish a generation.
        let slot = match self.generation_slots.clone().try_acquire_owned() {
            Ok(slot) => Ok(slot),
            Err(_) => {
                // Status only: this text never reaches emit, the answer or history.
                let screen = crate::screen::current().filter(|_| self.is_local());
                if let Some(screen) = &screen {
                    screen.busy("Жду локальную модель: занята другим запросом");
                }
                let slot = self.generation_slots.clone().acquire_owned().await;
                if let Some(screen) = &screen {
                    screen.busy("Локальная модель отвечает");
                }
                slot
            }
        };
        let _slot = slot.map_err(|_| transport("Очередь модельных запросов закрыта"))?;
        #[allow(dead_code)]
        enum LoopbackHold {
            Exclusive(tokio::sync::OwnedRwLockWriteGuard<()>),
            Shared(tokio::sync::OwnedRwLockReadGuard<()>),
        }
        let _loopback_hold = if let Some(gate) = &self.loopback_gate {
            if self.is_local() || gate.has_local() {
                let guard = match gate.lock.clone().try_write_owned() {
                    Ok(g) => g,
                    Err(_) => {
                        let screen = crate::screen::current().filter(|_| self.is_local());
                        if let Some(screen) = &screen {
                            screen.busy("Жду локальную модель: занята другим запросом");
                        }
                        let g = gate.lock.clone().write_owned().await;
                        if let Some(screen) = &screen {
                            screen.busy("Локальная модель отвечает");
                        }
                        g
                    }
                };
                Some(LoopbackHold::Exclusive(guard))
            } else {
                Some(LoopbackHold::Shared(gate.lock.clone().read_owned().await))
            }
        } else {
            None
        };
        let uploaded = self.prepare_images(messages).await?;
        let body = self.completion_body(messages, tools, &uploaded)?;
        let response = self
            .authorized_request(Method::POST, "chat/completions", Some(&body))
            .await?;
        let http_status = response.status().as_u16();
        let local = self.is_local();
        let is_sse = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|h| h.to_str().ok())
            .is_some_and(|h| {
                h.split(';')
                    .next()
                    .is_some_and(|h| h.trim() == "text/event-stream")
            });
        let giga = self.settings.kind == ProviderKind::GigaChat;
        let parsed: Result<Completion> = if is_sse {
            async {
                let completion = read_sse(
                    response,
                    self.idle(),
                    &self.settings,
                    Some(&self.last_stream_usage.0.usage),
                    emit,
                )
                .await?;
                validate_tool_output(&completion, tools, local)
                    .map_err(|err| attach_completion_usage(&completion, err))?;
                self.last_stream_usage.0.clear();
                Ok(completion)
            }
            .await
        } else {
            async {
                let value = read_json(response, self.idle()).await?;
                let mut accumulator =
                    Accumulator::with_sink(&self.settings, Some(&self.last_stream_usage.0.usage));
                if let Err(err) = accumulator.json_completion(&value, giga) {
                    return Err(accumulator.attach_usage(err));
                }
                accumulator.check_terminal_error()?;
                if let Err(err) = accumulator.flush_reasoning(false, &mut |_| {}) {
                    return Err(accumulator.attach_usage(err));
                }
                let completion = accumulator.finish()?;
                validate_tool_output(&completion, tools, local)
                    .map_err(|err| attach_completion_usage(&completion, err))?;
                if !completion.content.is_empty() {
                    emit(&completion.content);
                }
                self.last_stream_usage.0.clear();
                Ok(completion)
            }
            .await
        };
        parsed.map_err(|err| match err.downcast::<ProviderFailure>() {
            Ok(mut pf) => {
                pf.status.get_or_insert(http_status);
                pf.into()
            }
            Err(other) => other,
        })
    }

    pub async fn models(&mut self) -> Result<Vec<ModelInfo>> {
        Ok(self.models_with_origin().await?.0)
    }

    /// Returns `(models, verified_by_endpoint)` where `verified_by_endpoint` is `true`
    /// only when `GET /models` actually returned a `200 OK` JSON catalog (and `false`
    /// when `404/405` fell back to the configured model ID).
    pub(crate) async fn models_with_origin(&mut self) -> Result<(Vec<ModelInfo>, bool)> {
        let response = match self.authorized_request(Method::GET, "models", None).await {
            Ok(response) => response,
            Err(error)
                if error
                    .downcast_ref::<ProviderFailure>()
                    .is_some_and(|e| !e.from_oauth && matches!(e.status, Some(404 | 405))) =>
            {
                return Ok((
                    vec![ModelInfo {
                        id: self.model()?,
                        name: format!(
                            "{} (из конфигурации; список API недоступен)",
                            self.settings.model
                        ),
                        supports_tools: None,
                        ..ModelInfo::default()
                    }],
                    false,
                ));
            }
            Err(error) => return Err(error),
        };
        let value = read_json(response, self.idle()).await?;
        let models = value
            .get("data")
            .and_then(Value::as_array)
            .ok_or_else(|| protocol("API моделей не вернул массив data"))?;
        let local = self.is_local();
        let parsed: Vec<ModelInfo> = models
            .iter()
            .filter(|model| {
                // Local servers also list embedding models; they cannot run an agent.
                !local
                    || !model
                        .get("id")
                        .and_then(Value::as_str)
                        .is_some_and(crate::local_runtime::is_embedding_model)
            })
            .map(|model| {
                let id = model
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| protocol("Модель без идентификатора в ответе API"))?;
                let supports_tools = model
                    .get("supported_parameters")
                    .and_then(Value::as_array)
                    .map(|parameters| parameters.iter().any(|p| p.as_str() == Some("tools")))
                    .or_else(|| {
                        if self.settings.kind == ProviderKind::GigaChat {
                            Some(true)
                        } else {
                            None
                        }
                    });
                let (supports_reasoning, supported_efforts) =
                    reasoning_metadata(model, self.settings.kind);
                let supports_images = model
                    .get("architecture")
                    .and_then(|architecture| architecture.get("input_modalities"))
                    .and_then(Value::as_array)
                    .map(|modalities| {
                        modalities
                            .iter()
                            .any(|modality| modality.as_str() == Some("image"))
                    });
                Ok(ModelInfo {
                    local_runtime: if local {
                        match model.get("owned_by").and_then(Value::as_str) {
                            Some("llamacpp" | "llama.cpp") => {
                                Some(crate::local::LocalRuntime::LlamaCpp)
                            }
                            Some("mlx") => Some(crate::local::LocalRuntime::Mlx),
                            _ if id.starts_with("mlx-community/")
                                && model.get("loaded").is_some() =>
                            {
                                Some(crate::local::LocalRuntime::Mlx)
                            }
                            _ => None,
                        }
                    } else {
                        None
                    },
                    loaded: local && model.get("loaded").and_then(Value::as_bool) == Some(true),
                    id: id.into(),
                    name: model
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or(id)
                        .into(),
                    supports_tools,
                    context_length: model
                        .get("context_length")
                        .and_then(Value::as_u64)
                        .or_else(|| {
                            if local {
                                model.get("max_model_len").and_then(Value::as_u64)
                            } else {
                                None
                            }
                        })
                        .or_else(|| {
                            model
                                .get("top_provider")
                                .and_then(|provider| provider.get("context_length"))
                                .and_then(Value::as_u64)
                        }),
                    supports_reasoning,
                    supported_efforts,
                    supports_images,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok((parsed, true))
    }

    fn idle(&self) -> Duration {
        Duration::from_secs(self.settings.idle_timeout_secs)
    }

    fn model(&self) -> Result<String> {
        if self.settings.model.trim().is_empty() {
            return Err(protocol(
                "Модель не выбрана: выберите её через /model или --model",
            ));
        }
        if self.settings.kind != ProviderKind::Yandex || self.settings.model.starts_with("gpt://") {
            return Ok(self.settings.model.clone());
        }
        let folder = self
            .settings
            .folder_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                protocol("Для Yandex требуется folder_id или полный gpt:// URI модели")
            })?;
        Ok(format!("gpt://{folder}/{}", self.settings.model))
    }

    fn completion_body(
        &self,
        messages: &[Message],
        tools: &[ToolDefinition],
        uploaded: &BTreeMap<String, String>,
    ) -> Result<Value> {
        let giga = self.settings.kind == ProviderKind::GigaChat;
        let messages = if giga {
            giga_messages(messages, uploaded)?
        } else {
            compatible_messages(messages)?
        };
        let max_tokens = match &self.local {
            Some(local) => crate::context::effective_output(
                self.settings.max_output_tokens,
                lock(&local.runtime_context).unwrap_or(u32::MAX).min(
                    self.settings
                        .local
                        .as_ref()
                        .map_or(u32::MAX, |l| l.context_tokens),
                ),
            ),
            None => self.settings.max_output_tokens,
        };
        let mut body = json!({"model":self.model()?,"messages":messages,"stream":self.settings.stream,"max_tokens":max_tokens});
        if let Some(local) = self.settings.local.as_ref().filter(|_| self.is_local()) {
            // Effort is never sent to a local server; thinking only by explicit choice.
            if let Some(thinking) = local.thinking {
                body["chat_template_kwargs"] = json!({"enable_thinking":thinking});
                // `mlx_vlm.server` reads top-level `enable_thinking` and ignores
                // `chat_template_kwargs`; `mlx_lm`-compatible servers read `chat_template_kwargs`.
                if local.runtime == crate::local::LocalRuntime::Mlx {
                    body["enable_thinking"] = json!(thinking);
                }
            }
            if self.settings.stream && local.runtime.stream_usage() {
                body["stream_options"] = json!({"include_usage":true});
            }
            if !tools.is_empty() {
                body["tools"] = Value::Array(tools.iter().map(|t| json!({"type":"function","function":{"name":t.name,"description":t.description,"parameters":t.parameters}})).collect());
                body["tool_choice"] = json!("auto");
            }
            return Ok(body);
        }
        if !self.settings.effort.is_auto() {
            if self.settings.kind == ProviderKind::OpenRouter {
                body["reasoning"] = json!({"effort":self.settings.effort});
            } else {
                body["reasoning_effort"] = json!(self.settings.effort);
            }
        }
        if giga {
            // Native v1 never uses OpenAI tools or parallel calls.
            body["function_call"] = json!(if tools.is_empty() { "none" } else { "auto" });
            if !tools.is_empty() {
                body["functions"] = Value::Array(tools.iter().map(|t| json!({"name":t.name,"description":t.description,"parameters":giga_parameters(&t.parameters)})).collect());
            }
        } else {
            if self.settings.stream && self.settings.kind != ProviderKind::Yandex {
                body["stream_options"] = json!({"include_usage":true});
            }
            if !tools.is_empty() {
                body["tools"] = Value::Array(tools.iter().map(|t| json!({"type":"function","function":{"name":t.name,"description":t.description,"parameters":t.parameters}})).collect());
                body["tool_choice"] = json!("auto");
            }
        }
        Ok(body)
    }

    async fn authorized_request(
        &mut self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Response> {
        self.authorized_payload(method, path, body.map(RequestPayload::Json))
            .await
    }

    async fn prepare_images(&mut self, messages: &[Message]) -> Result<BTreeMap<String, String>> {
        let images = messages
            .iter()
            .flat_map(|message| &message.images)
            .collect::<Vec<_>>();
        if images.len() > crate::images::MAX_IMAGES {
            return Err(protocol(
                "В истории больше 10 изображений; выполните /compact или /new перед отправкой",
            ));
        }
        for message in messages {
            if !message.images.is_empty() && message.role != "user" {
                return Err(protocol(
                    "Изображения допустимы только в пользовательских сообщениях",
                ));
            }
            for image in &message.images {
                image.validate()?;
            }
        }
        if !images.is_empty()
            && self.is_local()
            && !self
                .settings
                .local
                .as_ref()
                .is_some_and(|local| local.vision)
        {
            return Err(protocol(LOCAL_NO_VISION));
        }
        if self.settings.kind != ProviderKind::GigaChat || images.is_empty() {
            return Ok(BTreeMap::new());
        }
        let cache = self.image_uploads.clone();
        let mut cache = cache.lock().await;
        for image in images {
            if cache.contains_key(&image.sha256) {
                continue;
            }
            let boundary = format!("rcode-{}", uuid::Uuid::new_v4().simple());
            let extension = if image.mime_type == "image/png" {
                "png"
            } else {
                "jpg"
            };
            // A replayable byte body uses the same bounded retry/auth/TLS path as JSON.
            // Filenames in MIME headers are generated, never taken from user text.
            let mut body = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"purpose\"\r\n\r\ngeneral\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"image.{extension}\"\r\nContent-Type: {}\r\n\r\n", image.mime_type).into_bytes();
            body.extend_from_slice(&image.data);
            body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
            let content_type = format!("multipart/form-data; boundary={boundary}");
            let response = self
                .authorized_payload(
                    Method::POST,
                    "files",
                    Some(RequestPayload::Multipart(&body, &content_type)),
                )
                .await?;
            let result = read_json(response, self.idle()).await?;
            let id = result["id"]
                .as_str()
                .filter(|id| !id.is_empty() && id.len() <= 256)
                .ok_or_else(|| protocol("Files API не вернул идентификатор изображения"))?;
            cache.insert(image.sha256.clone(), id.to_owned());
        }
        Ok(cache.clone())
    }

    async fn authorized_payload(
        &mut self,
        method: Method,
        path: &str,
        body: Option<RequestPayload<'_>>,
    ) -> Result<Response> {
        if self.gigachat_client.is_none()
            && crate::certificates::automatic_gigachat_ca(
                &self.settings,
                &self.base,
                self.auth_url.as_ref(),
            )
        {
            let certificate = crate::certificates::gigachat_root().await.map_err(|error| {
                transport(&format!("{error:#}. Повторите подключение или укажите собственный сертификат через --ca-file"))
            })?;
            self.gigachat_client = Some(
                client_builder()
                    .add_root_certificate(certificate)
                    .build()
                    .map_err(|_| transport("Не удалось настроить сертификат GigaChat"))?,
            );
        }
        let giga = self.settings.kind == ProviderKind::GigaChat;
        for auth_attempt in 0..=1 {
            let mut used_giga_token: Option<String> = None;
            let authorization = if self.is_local() {
                self.credential.as_ref().map(|key| format!("Bearer {key}"))
            } else if giga {
                let current_token = self.obtain_gigachat_token().await?;
                used_giga_token = Some(current_token.clone());
                Some(format!("Bearer {current_token}"))
            } else if self.settings.kind == ProviderKind::Yandex {
                let key = self.cloud_key();
                Some(
                    if key.starts_with("Bearer ") || key.starts_with("Api-Key ") {
                        key.to_owned()
                    } else {
                        format!("Api-Key {key}")
                    },
                )
            } else {
                Some(format!("Bearer {}", self.cloud_key()))
            };
            let mut request = self
                .client
                .request(method.clone(), endpoint(&self.base, path))
                .header(reqwest::header::ACCEPT, "application/json");
            if let Some(authorization) = &authorization {
                request = request.header(AUTHORIZATION, sensitive_header(authorization)?);
            }
            if self.settings.kind == ProviderKind::Yandex
                && let Some(folder) = self.settings.folder_id.as_deref().filter(|s| !s.is_empty())
            {
                request = request.header("OpenAI-Project", sensitive_header(folder)?);
            }
            if self.settings.kind == ProviderKind::OpenRouter {
                request = request.header("X-Title", "rcode");
            }
            if let Some(body) = &body {
                request = match body {
                    RequestPayload::Json(value) => request.json(value),
                    RequestPayload::Multipart(bytes, content_type) => request
                        .header(reqwest::header::CONTENT_TYPE, *content_type)
                        .body(bytes.to_vec()),
                };
            }
            let request = request
                .build()
                .map_err(|_| protocol("Не удалось сформировать HTTP-запрос"))?;
            let is_chat_completion = method == Method::POST && path == "chat/completions";
            let response = self.send_with_retry(request, is_chat_completion).await?;
            if is_chat_completion {
                self.last_stream_usage
                    .0
                    .chat_responded
                    .store(true, Ordering::Release);
            }
            if giga && response.status() == reqwest::StatusCode::UNAUTHORIZED && auth_attempt == 0 {
                drop(response);
                let _refresh_guard = self.token_refresh.lock().await;
                let current_valid = self.valid_cached_token();
                if current_valid.is_none() || current_valid.as_deref() == used_giga_token.as_deref()
                {
                    *lock(&self.token) = None;
                    let _ = self.refresh_token().await?;
                }
                continue;
            }
            return self.check_status(response).await;
        }
        unreachable!("bounded authorization loop always returns")
    }

    async fn obtain_gigachat_token(&self) -> Result<String> {
        if let Some(tok) = self.valid_cached_token() {
            return Ok(tok);
        }
        let _refresh_guard = self.token_refresh.lock().await;
        if let Some(tok) = self.valid_cached_token() {
            return Ok(tok);
        }
        self.refresh_token().await
    }

    fn valid_cached_token(&self) -> Option<String> {
        lock(&self.token)
            .as_ref()
            .filter(|t| t.expires_at_secs > epoch_seconds().saturating_add(60))
            .map(|t| t.value.clone())
    }

    /// Cloud providers always carry a key (enforced in `connect`).
    fn cloud_key(&self) -> &str {
        self.credential.as_deref().unwrap_or_default()
    }

    async fn refresh_token(&self) -> Result<String> {
        let key = self.cloud_key();
        let key = key.strip_prefix("Basic ").unwrap_or(key);
        let request = self
            .client
            .post(
                self.auth_url
                    .clone()
                    .ok_or_else(|| protocol("Не задан OAuth URL"))?,
            )
            .header(AUTHORIZATION, sensitive_header(&format!("Basic {key}"))?)
            .header("RqUID", uuid::Uuid::new_v4().to_string())
            .header(reqwest::header::ACCEPT, "application/json")
            .form(&[(
                "scope",
                self.settings
                    .scope
                    .as_deref()
                    .unwrap_or("GIGACHAT_API_PERS"),
            )])
            .build()
            .map_err(|_| protocol("Не удалось сформировать OAuth-запрос"))?;
        let response = self.send_with_retry(request, false).await?;
        let response = self.check_status(response).await.map_err(|err| {
            match err.downcast::<ProviderFailure>() {
                Ok(mut pf) => {
                    pf.from_oauth = true;
                    pf.into()
                }
                Err(other) => other,
            }
        })?;
        let value = read_json(response, self.idle()).await?;
        let token = value
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| protocol("OAuth-ответ не содержит access_token"))?;
        if let Some(sink) = &self.secret_sink {
            let mut secrets = sink.lock().unwrap_or_else(|e| e.into_inner());
            crate::redaction::push_secret_variants(&mut secrets, token);
        }
        sensitive_header(&format!("Bearer {token}"))?;
        let expires_at = value
            .get("expires_at")
            .and_then(Value::as_u64)
            .ok_or_else(|| protocol("OAuth-ответ не содержит expires_at"))?;
        // Both epoch seconds and the milliseconds used by deployed OAuth servers occur.
        let expires_at_secs = if expires_at > 100_000_000_000 {
            expires_at / 1000
        } else {
            expires_at
        };
        if expires_at_secs <= epoch_seconds() {
            return Err(fail(
                FailureKind::Auth,
                None,
                "OAuth-сервер вернул истёкший токен",
            ));
        }
        let owned = token.to_owned();
        *lock(&self.token) = Some(AccessToken {
            value: owned.clone(),
            expires_at_secs,
        });
        Ok(owned)
    }

    async fn send_with_retry(&self, request: Request, generation: bool) -> Result<Response> {
        // This deadline stops at response headers. A total reqwest timeout would
        // also cut off an active SSE stream; body reads have their own idle timer.
        let (seconds, setting) = if generation {
            (self.settings.request_timeout_secs, "request_timeout_secs")
        } else {
            (self.settings.idle_timeout_secs, "idle_timeout_secs")
        };
        for attempt in 0..=MAX_RETRIES {
            let next = request
                .try_clone()
                .ok_or_else(|| protocol("HTTP-запрос нельзя повторить"))?;
            let client = if let Some(local) = &self.local {
                &local.client
            } else if is_loopback(request.url()) {
                &self.loopback_client
            } else if crate::certificates::official_gigachat_url(request.url()) {
                self.gigachat_client.as_ref().unwrap_or(&self.client)
            } else {
                &self.client
            };
            let response = tokio::time::timeout(Duration::from_secs(seconds), client.execute(next))
                .await
                .map_err(|_| {
                    transport(&format!(
                        "Превышено время ожидания ответа API: {seconds} с ({setting}). После таймаута запрос автоматически не повторяется. При необходимости увеличьте {setting} и повторите вручную; ожидание можно прервать Ctrl+C."
                    ))
                })?
                .map_err(|error| {
                    if self.is_local() {
                        return transport(&format!(
                            "Локальный сервер {} {}",
                            self.base,
                            if error.is_connect() {
                                "не отвечает. Запустите его или выберите другой профиль через /provider"
                            } else {
                                "оборвал соединение; проверьте, что сервер работает"
                            }
                        ));
                    }
                    transport(if error.is_connect() {
                        "Не удалось подключиться к API; проверьте сеть и CA-сертификат"
                    } else {
                        "Ошибка HTTP-транспорта API"
                    })
                })?;
            if generation {
                self.last_stream_usage
                    .0
                    .chat_responded
                    .store(true, Ordering::Release);
            }
            if matches!(response.status().as_u16(), 429 | 502 | 503) && attempt < MAX_RETRIES {
                // Only the status/headers have been inspected; no response body was consumed.
                let wait = response
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|h| h.to_str().ok())
                    .and_then(|s| s.parse::<u64>().ok())
                    .map(|seconds| Duration::from_secs(seconds.min(3)))
                    .unwrap_or_else(|| Duration::from_millis(250 * (1 << attempt)));
                drop(response);
                tokio::time::sleep(wait).await;
                continue;
            }
            return Ok(response);
        }
        unreachable!("bounded retry loop always returns")
    }

    async fn check_status(&self, response: Response) -> Result<Response> {
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        let code = status.as_u16();
        if status.is_redirection() {
            return Err(fail(
                FailureKind::Protocol,
                Some(code),
                "API вернул перенаправление; укажите конечный HTTPS endpoint",
            ));
        }
        if matches!(code, 401 | 403) {
            if self.is_local()
                && let Some((kind, message)) = self.local_failure(code, "")
            {
                return Err(fail(kind, Some(code), &format!("{message} (HTTP {code})")));
            }
            return Err(fail(
                FailureKind::Auth,
                Some(code),
                &format!("API отклонил авторизацию; проверьте ключ, scope и права (HTTP {code})"),
            ));
        }
        // Inspect for known context errors, but never include an upstream body (which can echo prompts or secrets).
        let bytes = read_bytes(response, self.idle()).await.unwrap_or_default();
        let text = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
        if self.is_local()
            && let Some((kind, message)) = self.local_failure(code, &text)
        {
            return Err(fail(kind, Some(code), &format!("{message} (HTTP {code})")));
        }
        let (kind, message) = if matches!(code, 401 | 403) {
            (
                FailureKind::Auth,
                "API отклонил авторизацию; проверьте ключ, scope и права",
            )
        } else if code == 429 {
            (
                FailureKind::RateLimit,
                "Лимит запросов API исчерпан; повторите позже",
            )
        } else if code == 413
            || (matches!(code, 400 | 422)
                && [
                    "context_length",
                    "context length",
                    "context window",
                    "maximum context",
                    "max input tokens",
                    "token limit",
                    "too many tokens",
                ]
                .iter()
                .any(|s| text.contains(s)))
        {
            (
                FailureKind::Context,
                "Контекст превышает лимит модели; используйте /compact",
            )
        } else if matches!(code, 400 | 422)
            && text.contains("field 'properties.")
            && text.contains("expected: stringvalue, actual: arrayvalue")
        {
            (
                FailureKind::Protocol,
                "API отклонил схему параметров инструмента: провайдер ожидает один тип параметра, а не список типов",
            )
        } else if status.is_server_error() {
            (FailureKind::Transport, "Сервер API временно недоступен")
        } else {
            (
                FailureKind::Protocol,
                "API отклонил запрос; проверьте endpoint, модель и параметры",
            )
        };
        Err(fail(kind, Some(code), &format!("{message} (HTTP {code})")))
    }
}

impl ProviderClient {
    /// Runtime-aware explanations for local servers; the body is only inspected.
    fn local_failure(&self, code: u16, text: &str) -> Option<(FailureKind, String)> {
        let profile = self
            .settings
            .local
            .as_ref()
            .map_or(crate::local::DRAFT_PROFILE, |local| local.profile.as_str());
        if matches!(code, 401 | 403) {
            return Some((
                FailureKind::Auth,
                format!(
                    "Локальный сервер требует ключ или отклонил его. Сохраните ключ профиля: rcode local key {profile} --stdin"
                ),
            ));
        }
        let mentions_tools = text.contains("tool")
            && ["support", "jinja", "template", "not enabled"]
                .iter()
                .any(|marker| text.contains(marker));
        if matches!(code, 400 | 422 | 500) && mentions_tools {
            return Some((
                FailureKind::Protocol,
                "Локальная модель или сервер не поддерживает вызов инструментов (tools); запрос не повторялся. Выберите модель с function calling; для llama.cpp запустите сервер с --jinja".into(),
            ));
        }
        if matches!(code, 400 | 413 | 422 | 500)
            && [
                "context size",
                "context length",
                "context window",
                "exceeds the available context",
                "n_ctx",
                "too many tokens",
            ]
            .iter()
            .any(|marker| text.contains(marker))
        {
            return Some((
                FailureKind::Context,
                "Запрос не помещается в контекст локального сервера. Уменьшите context_tokens профиля до фактического контекста сервера или увеличьте контекст на стороне сервера; /compact сократит историю".into(),
            ));
        }
        if code == 404 {
            return Some((
                FailureKind::Protocol,
                format!(
                    "Локальный сервер не нашёл модель {} или endpoint; проверьте /model и адрес профиля {profile}",
                    crate::ui::safe(&self.settings.model)
                ),
            ));
        }
        None
    }
}

const LOCAL_NO_VISION: &str = "Модель профиля local не подтверждает изображения; запрос не отправлен. Если сервер и модель поддерживают vision, включите его явно: rcode local add ИМЯ --vision --force";

/// Local servers: no proxy, no redirects, and `localhost` pinned to
/// 127.0.0.1 inside the client: neither a resolver nor an IPv6 fallback can
/// send a profile key to another address (see `local::endpoint_identity`).
fn local_client_builder() -> reqwest::ClientBuilder {
    use std::net::{Ipv4Addr, SocketAddr};
    client_builder()
        .no_proxy()
        .resolve("localhost", SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
}

pub(crate) fn local_http_client() -> Result<Client> {
    local_client_builder()
        .connect_timeout(crate::local_runtime::PROBE_DEADLINE)
        .build()
        .map_err(|_| transport("Не удалось создать клиент локального сервера"))
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

fn client_builder() -> reqwest::ClientBuilder {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .user_agent(concat!("rcode/", env!("CARGO_PKG_VERSION")))
}

fn validate_tool_output(
    completion: &Completion,
    tools: &[ToolDefinition],
    local: bool,
) -> Result<()> {
    let text = completion.content.trim_start();
    if local
        && completion.tool_calls.is_empty()
        && !tools.is_empty()
        && ["<tool_call>", "<function=", "[TOOL_CALL_START]"]
            .iter()
            .any(|marker| text.starts_with(marker))
    {
        return Err(protocol(
            "Локальный сервер вернул вызов инструмента обычным текстом вместо tool_calls; действие не исполнялось. Для llama.cpp запустите сервер с --jinja и шаблоном модели с tool calling; для MLX и LM Studio проверьте поддержку tool calling у модели и сервера.",
        ));
    }
    if completion.tool_calls.is_empty()
        && let Some(rest) = completion
            .content
            .trim_start()
            .strip_prefix("[TOOL_CALL_START]")
        && let Some(name) = rest.lines().next()
        && tools.iter().any(|tool| tool.name == name.trim())
    {
        return Err(protocol(
            "Модель вывела вызов инструмента обычным текстом вместо tool_calls; действие не исполнялось. Выберите модель с корректным function calling через /model.",
        ));
    }
    Ok(())
}

/// Native Giga's function dialect rejects composition/negation in our schemas.
/// This changes only model guidance: the host still parses and validates every
/// tool argument against the full contract, including NUL and text/close rules.
fn giga_parameters(parameters: &Value) -> Value {
    fn project(schema: &mut Value) {
        let Some(object) = schema.as_object_mut() else {
            return;
        };
        object.remove("allOf");
        object.remove("not");
        if let Some(properties) = object.get_mut("properties").and_then(Value::as_object_mut) {
            for child in properties.values_mut() {
                project(child);
            }
        }
        for keyword in ["items", "additionalProperties"] {
            if let Some(child) = object.get_mut(keyword) {
                project(child);
            }
        }
        // Do not traverse enum/default/const/examples or property-name maps as
        // schemas: their literal objects and keys must survive unchanged.
    }
    let mut out = parameters.clone();
    project(&mut out);
    out
}

fn reasoning_metadata(model: &Value, kind: ProviderKind) -> (Option<bool>, Option<Vec<Effort>>) {
    let reasoning = model.get("reasoning");
    let efforts_value = reasoning
        .and_then(|reasoning| reasoning.get("supported_efforts"))
        .or_else(|| model.get("supported_efforts"));
    let mandatory = reasoning
        .and_then(|reasoning| reasoning.get("mandatory"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let supported_efforts = match efforts_value {
        Some(Value::Null) if kind == ProviderKind::OpenRouter => Some(
            Effort::all()
                .into_iter()
                .filter(|effort| !effort.is_auto() && (!mandatory || *effort != Effort::None))
                .collect(),
        ),
        Some(Value::Array(values)) => {
            let mut efforts = vec![];
            for value in values {
                if let Ok(effort) = serde_json::from_value::<Effort>(value.clone())
                    && !effort.is_auto()
                    && (!mandatory || effort != Effort::None)
                    && !efforts.contains(&effort)
                {
                    efforts.push(effort);
                }
            }
            Some(efforts)
        }
        _ => None,
    };
    let supports_reasoning = model
        .get("supports_reasoning")
        .and_then(Value::as_bool)
        .or_else(|| supported_efforts.as_ref().map(|_| true))
        .or_else(|| {
            if kind != ProviderKind::OpenRouter {
                return None;
            }
            model
                .get("supported_parameters")
                .and_then(Value::as_array)
                .map(|parameters| {
                    parameters.iter().any(|parameter| {
                        matches!(
                            parameter.as_str(),
                            Some("reasoning" | "reasoning.effort" | "reasoning_effort")
                        )
                    })
                })
        });
    (supports_reasoning, supported_efforts)
}

fn checked_url(value: &str) -> Result<Url> {
    let url = Url::parse(value).map_err(|_| protocol("Некорректный URL API"))?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(protocol(
            "URL API не должен содержать учётные данные, query или fragment",
        ));
    }
    let loopback = is_loopback(&url);
    if url.host_str().is_none()
        || !(url.scheme() == "https" || (url.scheme() == "http" && loopback))
    {
        return Err(protocol(
            "API требует HTTPS; HTTP разрешён только для loopback",
        ));
    }
    Ok(url)
}
fn is_loopback(url: &Url) -> bool {
    url.host_str()
        .is_some_and(crate::model_route::is_loopback_or_v4_mapped_host)
}
fn endpoint(base: &Url, path: &str) -> Url {
    let mut url = base.clone();
    url.set_path(&format!("{}/{}", base.path().trim_end_matches('/'), path));
    url
}
fn sensitive_header(value: &str) -> Result<HeaderValue> {
    let mut header = HeaderValue::from_str(value).map_err(|_| {
        fail(
            FailureKind::Auth,
            None,
            "Недопустимый формат заголовка авторизации",
        )
    })?;
    header.set_sensitive(true);
    Ok(header)
}
fn epoch_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn fail(kind: FailureKind, status: Option<u16>, message: &str) -> anyhow::Error {
    ProviderFailure {
        kind,
        status,
        message: message.into(),
        usage: None,
        from_oauth: false,
    }
    .into()
}
fn completion_reported_usage(completion: &Completion) -> Option<Usage> {
    (completion.usage_reported
        || completion.usage.input_tokens > 0
        || completion.usage.output_tokens > 0
        || completion.usage.cost_usd.is_some())
    .then(|| completion.usage.clone())
}
fn attach_completion_usage(completion: &Completion, err: anyhow::Error) -> anyhow::Error {
    let Some(usage) = completion_reported_usage(completion) else {
        return err;
    };
    match err.downcast::<ProviderFailure>() {
        Ok(mut pf) => {
            if pf.usage.is_none() {
                pf.usage = Some(usage);
            }
            pf.into()
        }
        Err(other) => other,
    }
}
fn protocol(message: &str) -> anyhow::Error {
    fail(FailureKind::Protocol, None, message)
}
fn transport(message: &str) -> anyhow::Error {
    fail(FailureKind::Transport, None, message)
}
fn idle_timeout(idle: Duration) -> anyhow::Error {
    transport(&format!(
        "API не передаёт данные: idle timeout {} с (idle_timeout_secs). После таймаута запрос автоматически не повторяется; повторите вручную при необходимости. Ожидание можно прервать Ctrl+C.",
        idle.as_secs()
    ))
}

fn compatible_messages(messages: &[Message]) -> Result<Vec<Value>> {
    messages
        .iter()
        .map(|message| {
            let mut value = json!({"role":message.role,"content":message.content});
            if !message.images.is_empty() {
                let mut parts = vec![json!({"type":"text","text":message.content.as_deref().unwrap_or_default()})];
                for image in &message.images {
                    parts.push(json!({"type":"image_url","image_url":{"url":format!("data:{};base64,{}", image.mime_type, BASE64.encode(&*image.data))}}));
                }
                value["content"] = Value::Array(parts);
            }
            if !message.tool_calls.is_empty() {
                value["tool_calls"] = serde_json::to_value(&message.tool_calls)
                    .map_err(|_| protocol("Не удалось сериализовать вызов инструмента"))?;
            }
            if let Some(id) = &message.tool_call_id {
                value["tool_call_id"] = json!(id);
            }
            if let Some(name) = &message.name {
                value["name"] = json!(name);
            }
            Ok(value)
        })
        .collect()
}

fn giga_messages(messages: &[Message], uploaded: &BTreeMap<String, String>) -> Result<Vec<Value>> {
    let mut output = vec![];
    let mut index = 0;
    while index < messages.len() {
        let message = &messages[index];
        if message.role == "assistant" && !message.tool_calls.is_empty() {
            let count = message.tool_calls.len();
            let results = messages
                .get(index + 1..index + 1 + count)
                .ok_or_else(|| protocol("История содержит незавершённые вызовы инструментов"))?;
            if results.iter().any(|r| r.role != "tool") {
                return Err(protocol(
                    "После вызова инструмента отсутствует его результат",
                ));
            }
            let mut used = HashSet::new();
            for (position, call) in message.tool_calls.iter().enumerate() {
                if !used.insert(&call.id) {
                    return Err(protocol("Повторный идентификатор вызова инструмента"));
                }
                let matching: Vec<_> = results
                    .iter()
                    .filter(|r| r.tool_call_id.as_deref() == Some(call.id.as_str()))
                    .collect();
                if matching.len() != 1 {
                    return Err(protocol("Нарушена связь вызова инструмента с результатом"));
                }
                let arguments: Value = serde_json::from_str(&call.function.arguments)
                    .map_err(|_| protocol("Некорректные JSON-аргументы в истории"))?;
                if !arguments.is_object() {
                    return Err(protocol("Аргументы функции должны быть JSON-объектом"));
                }
                let mut assistant = json!({"role":"assistant","content":if position == 0 { message.content.as_deref().unwrap_or("") } else { "" },"function_call":{"name":call.function.name,"arguments":arguments}});
                giga_metadata(message, &mut assistant);
                output.push(assistant);
                let result = matching[0];
                let result_text = result.content.as_deref().unwrap_or("");
                let content_json = match serde_json::from_str::<Value>(result_text) {
                    Ok(Value::Object(map)) => {
                        crate::context::serialize_receipt_map(&call.function.name, &map)
                    }
                    Ok(other) => json!({"result": other}).to_string(),
                    Err(_) => json!({"result": result_text}).to_string(),
                };
                output.push(
                    json!({"role":"function","name":call.function.name,"content":content_json}),
                );
            }
            index += count + 1;
        } else {
            if message.role == "tool" {
                return Err(protocol(
                    "Результат инструмента без соответствующего вызова",
                ));
            }
            let mut value =
                json!({"role":message.role,"content":message.content.as_deref().unwrap_or("")});
            if message.role == "assistant" {
                giga_metadata(message, &mut value);
            }
            if !message.images.is_empty() {
                // GigaChat permits one image per message, ten per request.
                for (position, image) in message.images.iter().enumerate() {
                    let mut part = value.clone();
                    if position > 0 {
                        part["content"] =
                            json!("Ещё одно изображение к тому же запросу пользователя.");
                    }
                    let id = uploaded
                        .get(&image.sha256)
                        .ok_or_else(|| protocol("Изображение не загружено в Files API"))?;
                    part["attachments"] = json!([id]);
                    output.push(part);
                }
            } else {
                output.push(value);
            }
            index += 1;
        }
    }
    Ok(output)
}
fn giga_metadata(message: &Message, value: &mut Value) {
    if let Some(meta) = &message.provider_meta
        && meta.kind == "gigachat"
        && let Some(state) = meta.data.get("functions_state_id").and_then(Value::as_str)
    {
        value["functions_state_id"] = json!(state);
    }
}

async fn read_bytes(response: Response, idle: Duration) -> Result<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_BODY as u64)
    {
        return Err(protocol("Ответ API превышает лимит 8 MiB"));
    }
    let mut stream = response.bytes_stream();
    let mut output = Vec::new();
    while let Some(chunk) = tokio::time::timeout(idle, stream.next())
        .await
        .map_err(|_| idle_timeout(idle))?
    {
        let chunk =
            chunk.map_err(|_| transport("Соединение API оборвалось во время чтения ответа"))?;
        if output.len().saturating_add(chunk.len()) > MAX_BODY {
            return Err(protocol("Ответ API превышает лимит 8 MiB"));
        }
        output.extend_from_slice(&chunk);
    }
    Ok(output)
}
async fn read_json(response: Response, idle: Duration) -> Result<Value> {
    let bytes = read_bytes(response, idle).await?;
    serde_json::from_slice(&bytes).map_err(|_| protocol("API вернул некорректный JSON"))
}

#[derive(Default)]
struct Accumulator<'a> {
    completion: Completion,
    calls: BTreeMap<u64, PartialCall>,
    terminal: bool,
    terminal_error: Option<&'static str>,
    yandex_name_ids: bool,
    /// Local servers only: reasoning fields and a leading `<think>` block are hidden.
    think: Option<crate::think::ThinkFilter>,
    usage_sink: Option<&'a Mutex<Option<Usage>>>,
}
#[derive(Default)]
struct PartialCall {
    id: String,
    name: String,
    arguments: String,
    kind: String,
}
impl<'a> Accumulator<'a> {
    fn with_sink(
        settings: &ProviderSettings,
        usage_sink: Option<&'a Mutex<Option<Usage>>>,
    ) -> Self {
        Self {
            yandex_name_ids: settings.kind == ProviderKind::Yandex,
            think: settings
                .local
                .as_ref()
                .filter(|_| settings.kind == ProviderKind::Local)
                .map(|local| crate::think::ThinkFilter::for_local(local.runtime, local.thinking)),
            usage_sink,
            ..Self::default()
        }
    }
    fn attach_usage(&self, err: anyhow::Error) -> anyhow::Error {
        attach_completion_usage(&self.completion, err)
    }
    fn check_terminal_error(&self) -> Result<()> {
        if let Some(msg) = self.terminal_error {
            return Err(self.attach_usage(protocol(msg)));
        }
        Ok(())
    }
    /// Emits text held back while deciding about a leading `<think>` block.
    fn flush_reasoning(
        &mut self,
        streaming: bool,
        emit: &mut (dyn FnMut(&str) + Send),
    ) -> Result<()> {
        let Some(filter) = self.think.as_mut() else {
            return Ok(());
        };
        let rest = filter
            .finish(&mut self.completion.reasoning)
            .map_err(|_| {
                protocol("Модель не закрыла блок рассуждений <think>, ответа нет. Увеличьте max_output_tokens профиля или отключите рассуждения (rcode local use ИМЯ --thinking off, если сервер это поддерживает)")
            })?;
        self.completion.content.push_str(&rest);
        if streaming && !rest.is_empty() {
            emit(&rest);
        }
        Ok(())
    }
    fn json_completion(&mut self, value: &Value, giga: bool) -> Result<()> {
        self.common(value)?;
        let choice = value
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|v| v.first())
            .ok_or_else(|| protocol("Ответ API не содержит choices"))?;
        let message = choice
            .get("message")
            .filter(|v| v.is_object())
            .ok_or_else(|| protocol("Ответ API не содержит message"))?;
        self.message_delta(message, giga, false, &mut |_| {})?;
        self.finish_reason(choice)?;
        Ok(())
    }
    fn common(&mut self, value: &Value) -> Result<()> {
        if let Some(model) = value.get("model").and_then(Value::as_str) {
            self.completion.model = Some(model.into());
        }
        if let Some(usage) = value.get("usage").filter(|v| !v.is_null()) {
            let input_tokens = usage
                .get("prompt_tokens")
                .or_else(|| usage.get("input_tokens"))
                .and_then(Value::as_u64);
            let output_tokens = usage
                .get("completion_tokens")
                .or_else(|| usage.get("output_tokens"))
                .and_then(Value::as_u64);
            self.completion.usage = Usage {
                input_tokens: input_tokens.unwrap_or(0),
                output_tokens: output_tokens.unwrap_or(0),
                cached_input_tokens: usage
                    .pointer("/prompt_tokens_details/cached_tokens")
                    .or_else(|| usage.get("precached_prompt_tokens"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                cost_usd: usage
                    .get("cost")
                    .and_then(Value::as_f64)
                    .filter(|cost| cost.is_finite() && *cost >= 0.0),
            };
            // The legacy main-session counters above keep their decoding exactly.
            // The final-review UI reports usage only when both authoritative
            // token counts were present and valid; partial objects are unknown.
            self.completion.usage_reported = input_tokens.is_some() && output_tokens.is_some();
            if let Some(sink) = self.usage_sink
                && let Some(reported) = completion_reported_usage(&self.completion)
            {
                *lock(sink) = Some(reported);
            }
        }
        if value.get("error").is_some_and(|error| !error.is_null()) {
            let code = value["error"]["code"]
                .as_u64()
                .and_then(|s| u16::try_from(s).ok());
            let kind = match code {
                Some(401 | 403) => FailureKind::Auth,
                Some(429) => FailureKind::RateLimit,
                _ => FailureKind::Protocol,
            };
            return Err(self.attach_usage(fail(
                kind,
                code,
                "API сообщил об ошибке генерации; ответ не завершён",
            )));
        }
        Ok(())
    }
    fn stream_event(
        &mut self,
        value: &Value,
        giga: bool,
        emit: &mut (dyn FnMut(&str) + Send),
    ) -> Result<()> {
        self.common(value)?;
        let choices = value
            .get("choices")
            .and_then(Value::as_array)
            .ok_or_else(|| protocol("SSE событие не содержит choices"))?;
        for choice in choices {
            if choice
                .get("index")
                .and_then(Value::as_u64)
                .is_some_and(|i| i != 0)
            {
                continue;
            }
            if let Some(delta) = choice.get("delta") {
                self.message_delta(delta, giga, true, emit)?;
            }
            self.finish_reason(choice)?;
        }
        Ok(())
    }
    fn message_delta(
        &mut self,
        delta: &Value,
        giga: bool,
        streaming: bool,
        emit: &mut (dyn FnMut(&str) + Send),
    ) -> Result<()> {
        if delta
            .get("refusal")
            .and_then(Value::as_str)
            .is_some_and(|text| !text.is_empty())
        {
            self.completion.refusal = true;
        }
        if let Some(role) = delta.get("role").and_then(Value::as_str)
            && !matches!(role, "assistant" | "")
        {
            return Err(protocol("Неожиданная роль в ответе модели"));
        }
        if self.terminal
            && (delta
                .get("content")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
                || delta
                    .get("tool_calls")
                    .and_then(Value::as_array)
                    .is_some_and(|calls| !calls.is_empty())
                || delta
                    .get("function_call")
                    .is_some_and(|call| !call.is_null()))
        {
            return Err(protocol("SSE содержит новые данные после finish_reason"));
        }
        if self.think.is_some() {
            for field in ["reasoning_content", "reasoning"] {
                if let Some(text) = delta.get(field).and_then(Value::as_str) {
                    self.completion.reasoning.push_str(text);
                }
            }
        }
        if let Some(content) = delta.get("content").filter(|v| !v.is_null()) {
            let text = content
                .as_str()
                .ok_or_else(|| protocol("API вернул нетекстовый content"))?;
            let visible = match self.think.as_mut() {
                Some(filter) => filter.push(text, &mut self.completion.reasoning),
                None => text.to_owned(),
            };
            self.completion.content.push_str(&visible);
            if streaming && !visible.is_empty() {
                emit(&visible);
            }
        }
        if giga {
            if let Some(state) = delta.get("functions_state_id").and_then(Value::as_str) {
                self.completion.provider_meta = Some(ProviderMeta {
                    kind: "gigachat".into(),
                    data: json!({"functions_state_id":state}),
                });
            }
            if let Some(call) = delta.get("function_call").filter(|v| !v.is_null()) {
                self.call_delta(0, call, true, streaming)?;
            }
        } else if let Some(calls) = delta.get("tool_calls").and_then(Value::as_array) {
            for (position, call) in calls.iter().enumerate() {
                let index = if streaming {
                    call.get("index")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| protocol("SSE tool_call не содержит index"))?
                } else {
                    position as u64
                };
                let partial = self.calls.entry(index).or_default();
                if let Some(id) = call.get("id").and_then(Value::as_str) {
                    partial.id.push_str(id);
                }
                if let Some(kind) = call.get("type").and_then(Value::as_str) {
                    partial.kind = kind.into();
                }
                if let Some(function) = call.get("function") {
                    self.call_delta(index, function, false, streaming)?;
                }
            }
        }
        if self.calls.len() > MAX_CALLS {
            return Err(protocol("Слишком много вызовов инструментов в ответе API"));
        }
        Ok(())
    }
    fn call_delta(
        &mut self,
        index: u64,
        function: &Value,
        giga: bool,
        streaming: bool,
    ) -> Result<()> {
        let partial = self.calls.entry(index).or_default();
        if let Some(name) = function.get("name").and_then(Value::as_str) {
            partial.name.push_str(name);
        }
        if let Some(arguments) = function.get("arguments") {
            if let Some(text) = arguments.as_str() {
                partial.arguments.push_str(text);
            } else if giga && arguments.is_object() && (!streaming || partial.arguments.is_empty())
            {
                partial.arguments = arguments.to_string();
            } else {
                return Err(protocol("Некорректный формат аргументов функции"));
            }
        }
        Ok(())
    }
    fn finish_reason(&mut self, choice: &Value) -> Result<()> {
        if let Some(reason) = choice.get("finish_reason").and_then(Value::as_str) {
            if self.terminal && self.completion.finish_reason != reason {
                return Err(self.attach_usage(protocol("Противоречивый finish_reason в SSE")));
            }
            if !matches!(reason, "stop" | "tool_calls" | "function_call") {
                self.terminal_error = Some(if reason == "length" {
                    "Ответ модели обрезан лимитом токенов; увеличьте max_output_tokens"
                } else {
                    "Модель не завершила ответ (фильтрация или ошибка генерации)"
                });
            }
            self.completion.finish_reason = reason.into();
            self.terminal = true;
        }
        Ok(())
    }
    fn finish(mut self) -> Result<Completion> {
        self.check_terminal_error()?;
        if !self.terminal {
            return Err(self.attach_usage(protocol(
                "Ответ API оборвался до finish_reason; инструменты не исполнены",
            )));
        }
        let mut ids = HashSet::new();
        for (_, partial) in std::mem::take(&mut self.calls) {
            if partial.name.is_empty() || (!partial.kind.is_empty() && partial.kind != "function") {
                return Err(self.attach_usage(protocol("Неполное описание вызова инструмента")));
            }
            let arguments: Value = serde_json::from_str(&partial.arguments).map_err(|_| {
                self.attach_usage(protocol(
                    "Аргументы инструмента содержат неполный или некорректный JSON",
                ))
            })?;
            if !arguments.is_object() {
                return Err(
                    self.attach_usage(protocol("Аргументы инструмента должны быть JSON-объектом"))
                );
            }
            // Some Yandex models use the function name as a non-unique ID.
            // Distinct structured indexes remain distinct calls; only their
            // correlation IDs are replaced, exactly as for a missing ID.
            let id =
                if partial.id.is_empty() || (self.yandex_name_ids && partial.id == partial.name) {
                    format!("call_{}", uuid::Uuid::new_v4().simple())
                } else {
                    partial.id
                };
            if !ids.insert(id.clone()) {
                return Err(
                    self.attach_usage(protocol("Повторный идентификатор вызова инструмента"))
                );
            }
            self.completion.tool_calls.push(ToolCall {
                id,
                kind: "function".into(),
                function: FunctionCall {
                    name: partial.name,
                    arguments: partial.arguments,
                },
            });
        }
        if matches!(
            self.completion.finish_reason.as_str(),
            "tool_calls" | "function_call"
        ) && self.completion.tool_calls.is_empty()
        {
            return Err(
                self.attach_usage(protocol("Модель завершила вызов функции без её аргументов"))
            );
        }
        Ok(self.completion)
    }
}

async fn read_sse(
    response: Response,
    idle: Duration,
    settings: &ProviderSettings,
    usage_sink: Option<&Mutex<Option<Usage>>>,
    emit: &mut (dyn FnMut(&str) + Send),
) -> Result<Completion> {
    let kind = settings.kind;
    if response
        .content_length()
        .is_some_and(|length| length > MAX_BODY as u64)
    {
        return Err(protocol("Ответ API превышает лимит 8 MiB"));
    }
    let mut stream = response.bytes_stream();
    let mut pending = Vec::<u8>::new();
    let mut data = String::new();
    let mut bytes = 0usize;
    let giga = kind == ProviderKind::GigaChat;
    let mut accumulator = Accumulator::with_sink(settings, usage_sink);
    while let Some(chunk) = tokio::time::timeout(idle, stream.next())
        .await
        .map_err(|_| accumulator.attach_usage(idle_timeout(idle)))?
    {
        let chunk = chunk.map_err(|_| {
            accumulator.attach_usage(transport(
                "SSE-соединение оборвалось; частичный ответ не сохранён",
            ))
        })?;
        bytes = bytes.saturating_add(chunk.len());
        if bytes > MAX_BODY {
            return Err(accumulator.attach_usage(protocol("Ответ API превышает лимит 8 MiB")));
        }
        pending.extend_from_slice(&chunk);
        let mut consumed = 0;
        while let Some(relative) = pending[consumed..].iter().position(|b| *b == b'\n') {
            let end = consumed + relative;
            let mut line = &pending[consumed..end];
            if line.last() == Some(&b'\r') {
                line = &line[..line.len() - 1];
            }
            let line = std::str::from_utf8(line).map_err(|_| {
                accumulator.attach_usage(protocol("SSE содержит некорректный UTF-8"))
            })?;
            if line.is_empty() {
                if !data.is_empty() {
                    if data.trim() == "[DONE]" {
                        accumulator.check_terminal_error()?;
                        if let Err(err) = accumulator.flush_reasoning(true, emit) {
                            return Err(accumulator.attach_usage(err));
                        }
                        return accumulator.finish();
                    }
                    let value: Value = serde_json::from_str(&data).map_err(|_| {
                        accumulator.attach_usage(protocol("SSE содержит некорректный JSON"))
                    })?;
                    if let Err(err) = accumulator.stream_event(&value, giga, emit) {
                        return Err(accumulator.attach_usage(err));
                    }
                    data.clear();
                }
            } else if let Some(value) = line.strip_prefix("data:") {
                if !data.is_empty() {
                    data.push('\n');
                }
                data.push_str(value.strip_prefix(' ').unwrap_or(value));
            }
            consumed = end + 1;
        }
        pending.drain(..consumed);
    }
    accumulator.check_terminal_error()?;
    Err(accumulator.attach_usage(protocol(
        "SSE оборвался до [DONE]; частичный ответ не сохранён, инструменты не исполнены",
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_local_budget_transfers_calibration_without_runtime_context() {
        let mlx = ProviderSettings {
            kind: ProviderKind::Local,
            model: "mlx-community/Qwen3.8-27B".into(),
            base_url: Some("http://127.0.0.1:8080/v1".into()),
            local: Some(crate::local::LocalSettings {
                profile: "mlx".into(),
                runtime: crate::local::LocalRuntime::Mlx,
                context_tokens: 8192,
                vision: false,
                key_required: false,
                thinking: None,
            }),
            ..ProviderSettings::new(ProviderKind::Local)
        };
        let parent = ProviderClient::connect(mlx.clone(), None).unwrap();
        let child = ProviderClient::connect(mlx, None).unwrap();
        let sample = [Message::user("x".repeat(400))];
        let before = child.context_budget(0).request_used(&sample);

        parent.observe_prompt_tokens(100, 180);
        child.copy_local_budget_from(&parent);

        let after = child.context_budget(0).request_used(&sample);
        assert!(
            after > before,
            "expected calibrated usage > {before}, got {after}"
        );

        // Session-level sync must remain strictly monotone even when synced against an uncalibrated client.
        let tmp = tempfile::tempdir().unwrap();
        let mut session = crate::state::Session::new(tmp.path(), parent.settings.clone()).unwrap();
        session.sync_local_client_budget(&parent.settings, &parent);
        let stale = ProviderClient::connect(parent.settings.clone(), None).unwrap();
        session.sync_local_client_budget(&parent.settings, &stale);
        assert_eq!(stale.context_budget(0).request_used(&sample), after);
    }
}
