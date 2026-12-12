//! Создание и изменение профиля чтения без переключения основного провайдера.
use crate::{
    app::Events,
    config::{ConfigStore, LocalProfileWrite, ProviderKind, ProviderSettings, Settings},
    interactive::choose,
    local::{self, LocalRuntime, endpoint_identity},
    local_app, local_ui,
    protocol::ModelInfo,
    terminal::{Choice, field},
};
use anyhow::{Context, Result, bail};

pub(super) enum Selection {
    Existing(Box<ProviderSettings>),
    Saved(String),
}

fn choice(label: &str, detail: impl Into<String>) -> Choice {
    Choice {
        label: label.to_owned(),
        detail: detail.into(),
        enabled: true,
    }
}

pub(super) async fn pick(
    rich: bool,
    store: &ConfigStore,
    settings: &mut Settings,
    primary: &ProviderSettings,
    events: &Events,
) -> Result<Option<Selection>> {
    let secret_snap = events.secret_snapshot();
    let mut entries: Vec<(Choice, ProviderSettings)> = settings
        .local
        .profiles
        .keys()
        .filter_map(|name| {
            let profile = crate::model_route::configured_local_profile(settings, name)
                .ok()
                .flatten()?;
            if profile.validate().is_err()
                || profile.ca_file.as_ref().is_some_and(|ca| !ca.is_absolute())
                || events.redact(name) != *name
                || events.redact(&profile.model) != profile.model
                || crate::model_route::ensure_route_free_of_secrets(store, &profile, &secret_snap)
                    .is_err()
            {
                return None;
            }
            let has_vision = profile.local.as_ref().is_some_and(|local| local.vision);
            let has_cred = !matches!(
                store.credential_for(&profile).ok(),
                None | Some(crate::config::CredentialState::Missing)
            );
            let choice = Choice {
                label: name.clone(),
                detail: format!(
                    "{}{} · {}",
                    if !has_vision {
                        "без --vision · "
                    } else if !has_cred {
                        "нет ключа · "
                    } else {
                        ""
                    },
                    profile.base_url.as_deref()?,
                    profile.model
                ),
                enabled: has_vision && has_cred,
            };
            Some((choice, profile))
        })
        .collect();
    let selected = settings.vision.provider.as_deref() == Some("local");
    let current = entries
        .iter()
        .position(|(c, _)| selected && settings.vision.model.as_ref() == Some(&c.label));
    let mut choices = vec![choice(
        "+ Добавить сервер",
        "Порт или URL · создать профиль для изображений",
    )];
    if !entries.is_empty() {
        choices.push(choice(
            "Изменить профиль",
            "Адрес, модель, тип сервера и лимиты",
        ));
    }
    let offset = choices.len();
    choices.extend(entries.iter().map(|(c, _)| c.clone()));
    let initial = current
        .filter(|i| entries[*i].0.enabled)
        .map_or(0, |i| i + offset);
    let Some(index) = choose("Модель чтения · профиль", &choices, initial, rich)?
    else {
        return Ok(None);
    };
    if index >= offset {
        return Ok(Some(Selection::Existing(Box::new(
            entries.swap_remove(index - offset).1,
        ))));
    }
    let old = if index == 1 {
        let options: Vec<_> = entries
            .iter()
            .map(|(c, _)| {
                let main = (primary.kind == ProviderKind::Local
                    && local_app::profile_name(primary) == c.label)
                    || (settings.active == ProviderKind::Local
                        && settings.local.active.as_ref() == Some(&c.label));
                let mut item = c.clone();
                item.enabled = !main;
                if main {
                    item.detail = "Основная модель · добавьте отдельный профиль".into();
                }
                item
            })
            .collect();
        let initial = current
            .filter(|i| options[*i].enabled)
            .or_else(|| options.iter().position(|c| c.enabled));
        let Some(initial) = initial else {
            bail!("Это основной профиль. Выберите «+ Добавить сервер»")
        };
        let Some(i) = choose("Изменить профиль чтения", &options, initial, rich)?
        else {
            return Ok(None);
        };
        Some(&entries[i].1)
    } else {
        None
    };
    edit(rich, store, settings, old, events).await
}

fn address(input: &str) -> Result<(String, u16)> {
    let url = if input.bytes().all(|c| c.is_ascii_digit()) {
        let port = input
            .parse::<u16>()
            .context("Порт должен быть от 1 до 65535")?;
        format!("http://127.0.0.1:{port}/v1")
    } else {
        input.to_owned()
    };
    let port = local::validate_local_endpoint(&url)?
        .port_or_known_default()
        .filter(|p| *p > 0)
        .context("Порт должен быть от 1 до 65535")?;
    Ok((url, port))
}

async fn edit(
    rich: bool,
    store: &ConfigStore,
    settings: &mut Settings,
    old: Option<&ProviderSettings>,
    events: &Events,
) -> Result<Option<Selection>> {
    let default = old.and_then(|p| p.base_url.as_deref()).unwrap_or_default();
    let Some(input) = field("Порт или URL", default, rich)? else {
        return Ok(None);
    };
    let (url, port) = address(&input)?;
    let moved = old.is_some() && endpoint_identity(default) != endpoint_identity(&url);
    let mut profile = old.cloned().unwrap_or_else(|| {
        let name = settings.local.unique_name(&format!("vision-{port}"));
        local::profile_settings(&name, &url, LocalRuntime::OpenAi, "")
    });
    let name = local_app::profile_name(&profile).to_owned();
    profile.base_url = Some(url);
    let old_key = old
        .map(|p| store.credential_for(p))
        .transpose()?
        .and_then(|state| state.into_key());
    let initial_key = old_key.as_ref().filter(|_| !moved);
    let params = profile.local.as_mut().context("Нет параметров local")?;
    params.vision = true;
    if moved {
        params.key_required = false;
        profile.model.clear();
        profile.ca_file = None;
    }
    let protected = params.key_required;
    if let Some(screen) = crate::screen::current() {
        screen.busy("Получаю список моделей");
    }
    let catalog = local_ui::catalog_for_connect(
        store,
        old,
        &profile,
        initial_key.cloned(),
        false,
        protected,
        &events.secret_snapshot(),
    )
    .await;
    if let Some(screen) = crate::screen::current() {
        screen.pause();
    }
    let (models, new_key) = match catalog {
        Ok(out) => (out.models, out.newly_entered_key),
        Err(local_ui::ConnectCatalogError::Fatal(e)) => return Err(e),
        Err(local_ui::ConnectCatalogError::Unreachable(_)) => {
            notice!("Каталог недоступен. Проверьте адрес или введите ID вручную.");
            (Vec::new(), None)
        }
    };
    if let Some(key) = &new_key {
        events.remember(key.clone());
    }
    events.refresh_keys(store)?;
    crate::model_route::ensure_route_free_of_secrets(store, &profile, &events.secret_snapshot())?;
    let dict = crate::model_route::build_route_secret_dictionary(store, &events.secret_snapshot())?;
    let mut models = local_ui::filter_local_models_preserving_order(models, dict.as_ref());
    models.sort_by_key(|m| (!m.loaded, m.id != profile.model));
    let Some(id) = pick_model(&models, &profile.model, rich)? else {
        return Ok(None);
    };
    let changed = moved || profile.model != id;
    profile.model = id;
    if old.is_none() && new_key.is_none() {
        profile.local.as_mut().unwrap().runtime = match port {
            11434 => LocalRuntime::Ollama,
            1234 => LocalRuntime::LmStudio,
            _ => models
                .iter()
                .find(|m| m.id == profile.model)
                .and_then(|m| m.local_runtime)
                .unwrap_or(LocalRuntime::OpenAi),
        };
    }
    crate::model_route::ensure_route_free_of_secrets(store, &profile, &events.secret_snapshot())?;
    profile.validate()?;
    let key = new_key.as_ref().or(initial_key).map(String::as_str);
    if !confirm(
        &mut profile,
        &models,
        key,
        changed,
        moved && old_key.is_some(),
        rich,
    )
    .await?
    {
        return Ok(None);
    }
    let write = LocalProfileWrite::Vision {
        expected: old,
        expected_key: old_key.as_deref(),
        selection: &settings.vision,
    };
    *settings = store
        .save_local_profile(&name, write, profile, new_key.as_deref(), || {
            events.secret_snapshot()
        })?
        .0;
    Ok(Some(Selection::Saved(name)))
}

fn pick_model(models: &[ModelInfo], current: &str, rich: bool) -> Result<Option<String>> {
    let mut list: Vec<_> = models
        .iter()
        .map(|m| {
            let mut item = choice(
                &m.id,
                if m.supports_images == Some(false) {
                    "без изображений"
                } else if m.loaded {
                    "загружена"
                } else if m.supports_images == Some(true) {
                    "изображения"
                } else {
                    "поддержка изображений неизвестна"
                },
            );
            item.enabled = m.supports_images != Some(false);
            item
        })
        .collect();
    list.push(choice("Ввести ID вручную", current));
    let initial = models
        .iter()
        .position(|m| m.id == current && m.supports_images != Some(false))
        .or_else(|| list.iter().position(|item| item.enabled))
        .unwrap_or_default();
    let Some(index) = choose("Модель чтения · ID", &list, initial, rich)? else {
        return Ok(None);
    };
    if let Some(model) = models.get(index) {
        return Ok(Some(model.id.clone()));
    }
    field("ID модели", current, rich)
}

async fn confirm(
    profile: &mut ProviderSettings,
    models: &[ModelInfo],
    key: Option<&str>,
    changed: bool,
    drop_key: bool,
    rich: bool,
) -> Result<bool> {
    let initial_context = profile.local.as_ref().unwrap().context_tokens;
    let mut automatic = changed;
    let mut detected = local_app::detect_profile_context(profile, key, models).await;
    if automatic && let Some(n) = detected {
        local_app::set_context(profile, n);
    }
    loop {
        let local = profile.local.as_ref().unwrap();
        let ctx = local.context_tokens;
        let output = profile.max_output_tokens;
        let hint = match detected {
            Some(n) if automatic => format!("{n} · авто"),
            Some(n) => format!("{ctx} · сервер сообщает {n}"),
            None => format!("{ctx} · сервер не сообщил лимит"),
        };
        let mut options = vec![
            choice(
                "Сохранить и выбрать",
                if drop_key {
                    "Ключ прежнего адреса будет удалён"
                } else {
                    "Для чтения изображений"
                },
            ),
            choice("Тип сервера", local.runtime.label()),
            choice("Контекст", hint),
            choice("Лимит ответа", output.to_string()),
        ];
        if let Some(n) = detected
            && n != ctx
        {
            options.push(choice("Взять контекст сервера", n.to_string()));
        }
        let title = format!(
            "{} · {} · {}",
            local.profile,
            profile.base_url.as_deref().unwrap_or_default(),
            profile.model
        );
        match choose(&title, &options, 0, rich)? {
            None => return Ok(false),
            Some(0) => {
                profile.validate()?;
                return Ok(true);
            }
            Some(1) => {
                let runtimes = LocalRuntime::all();
                let options: Vec<_> = runtimes
                    .iter()
                    .map(|r| choice(r.as_str(), r.label()))
                    .collect();
                let initial = runtimes
                    .iter()
                    .position(|r| *r == local.runtime)
                    .unwrap_or_default();
                if let Some(i) = choose("Тип сервера", &options, initial, rich)?
                    && i != initial
                {
                    profile.local.as_mut().unwrap().runtime = runtimes[i];
                    detected = local_app::detect_profile_context(profile, key, models).await;
                    if automatic {
                        local_app::set_context(profile, detected.unwrap_or(initial_context));
                    }
                }
            }
            Some(2) => {
                if let Some(raw) = field("Контекст в токенах", &ctx.to_string(), rich)?
                {
                    if let Ok(tokens) = raw.parse::<u32>()
                        && (local::MIN_CONTEXT_TOKENS..=local::MAX_CONTEXT_TOKENS).contains(&tokens)
                    {
                        local_app::set_context(profile, tokens);
                        automatic = false;
                    } else {
                        notice!("Укажите контекст от 2048 до 1048576 токенов");
                    }
                }
            }
            Some(3) => {
                if let Some(raw) = field("Лимит ответа в токенах", &output.to_string(), rich)?
                {
                    let cap = local::MAX_OUTPUT_TOKENS.min(ctx / 4);
                    if let Ok(tokens) = raw.parse::<u32>()
                        && (1..=cap).contains(&tokens)
                    {
                        profile.max_output_tokens = tokens;
                    } else {
                        notice!("Укажите лимит ответа от 1 до {cap} токенов");
                    }
                }
            }
            _ => {
                if let Some(n) = detected {
                    local_app::set_context(profile, n);
                    automatic = true;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn port_or_explicit_loopback_only() {
        assert_eq!(
            address("18097").unwrap(),
            ("http://127.0.0.1:18097/v1".to_owned(), 18097)
        );
        assert_eq!(address("https://[::1]:8080/api/v1").unwrap().1, 8080);
        for input in [
            "",
            "0",
            "65536",
            "http://127.0.0.1:0/v1",
            "https://example.org/v1",
            "http://u:p@localhost/v1",
        ] {
            assert!(address(input).is_err());
        }
    }

    #[test]
    fn vision_save_does_not_overwrite_concurrent_profile_or_key_changes() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConfigStore::at(dir.path().join("home")).unwrap();
        let mut profile = local::profile_settings(
            "reader",
            "http://127.0.0.1:18092/v1",
            LocalRuntime::Mlx,
            "vl",
        );
        profile.local.as_mut().unwrap().vision = true;
        let (settings, _) = store
            .commit_local_profile_add("reader", false, false, false, profile, Some("old-test-key"))
            .unwrap();
        let expected = &settings.local.profiles["reader"];
        let mut moved = expected.clone();
        moved.base_url = Some("http://127.0.0.1:18097/v1".into());
        let save = |key| {
            store.save_local_profile(
                "reader",
                LocalProfileWrite::Vision {
                    expected: Some(expected),
                    expected_key: Some(key),
                    selection: &settings.vision,
                },
                moved.clone(),
                None,
                Vec::new,
            )
        };
        store
            .commit_local_profile_key(expected, "reader", "new-test-key")
            .unwrap();
        assert!(save("old-test-key").is_err());
        store
            .update_settings(|s| {
                s.local.profiles.get_mut("reader").unwrap().model = "other".into();
                Ok(())
            })
            .unwrap();
        assert!(save("new-test-key").is_err());
        let disk = store.load().unwrap();
        assert!(disk.vision.is_unset());
        assert_eq!(disk.local.profiles["reader"].model, "other");
        assert_eq!(
            store
                .credential_for(expected)
                .unwrap()
                .into_key()
                .as_deref(),
            Some("new-test-key")
        );
    }
}
