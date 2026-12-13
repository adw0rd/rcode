//! Общий редактор локальных профилей для /model и /vision.
use crate::{
    app::Events,
    config::{ConfigStore, LocalProfileWrite, ProviderKind, ProviderSettings, Settings},
    interactive::choose,
    local::{self, LocalRuntime, endpoint_identity},
    local_app, local_ui,
    protocol::ModelInfo,
    terminal::{Choice, field},
};
use anyhow::{Context, Result};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    Main,
    Vision,
}

pub(crate) fn choice(label: &str, detail: impl Into<String>) -> Choice {
    Choice {
        label: label.to_owned(),
        detail: detail.into(),
        enabled: true,
    }
}

pub(crate) fn profiles(
    settings: &Settings,
    store: &ConfigStore,
    events: &Events,
    purpose: Purpose,
) -> Vec<(Choice, ProviderSettings)> {
    let secret_snap = events.secret_snapshot();
    settings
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
                    if purpose == Purpose::Vision && !has_vision {
                        "без --vision · "
                    } else if !has_cred {
                        "нет ключа · "
                    } else {
                        ""
                    },
                    profile.base_url.as_deref()?,
                    profile.model
                ),
                enabled: purpose == Purpose::Main || (has_vision && has_cred),
            };
            Some((choice, profile))
        })
        .collect()
}

pub(crate) async fn edit_main(
    rich: bool,
    store: &ConfigStore,
    settings: &mut Settings,
    primary: &ProviderSettings,
    events: &Events,
) -> Result<Option<ProviderSettings>> {
    *settings = store.load()?;
    events.refresh_keys(store)?;
    let entries = profiles(settings, store, events, Purpose::Main);
    if entries.is_empty() {
        crate::screen::notice(
            "Нет локальных профилей для редактирования. Выберите «+ Добавить модель».",
        );
        return Ok(None);
    }
    let current = if primary.kind == ProviderKind::Local {
        Some(local_app::profile_name(primary))
    } else {
        settings.local.active.as_deref()
    };
    let initial = entries
        .iter()
        .position(|(c, _)| Some(c.label.as_str()) == current)
        .unwrap_or_default();
    let options: Vec<_> = entries.iter().map(|(c, _)| c.clone()).collect();
    let Some(i) = choose(
        "Локальные профили · редактирование",
        &options,
        initial,
        rich,
    )?
    else {
        return Ok(None);
    };
    edit(
        rich,
        store,
        settings,
        Some(&entries[i].1),
        events,
        Purpose::Main,
    )
    .await
}

pub(crate) async fn edit(
    rich: bool,
    store: &ConfigStore,
    settings: &mut Settings,
    old: Option<&ProviderSettings>,
    events: &Events,
    purpose: Purpose,
) -> Result<Option<ProviderSettings>> {
    let default = old.and_then(|p| p.base_url.as_deref()).unwrap_or_default();
    let Some(input) = field("Порт или URL", default, rich)? else {
        return Ok(None);
    };
    let url = local_app::resolve_address(store, &input, &events.secret_snapshot()).await?;
    let port = local::validate_local_endpoint(&url)?
        .port_or_known_default()
        .context("Укажите порт")?;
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
    if purpose == Purpose::Vision {
        params.vision = true;
    }
    if moved {
        params.key_required = false;
        profile.model.clear();
        profile.ca_file = None;
    }
    let protected = params.key_required;
    let catalog = crate::local_app::connection_request(
        "Получаю список моделей",
        local_ui::catalog_for_connect(
            store,
            old,
            &profile,
            initial_key.cloned(),
            false,
            protected,
            &events.secret_snapshot(),
        ),
    )
    .await?;
    let (models, new_key) = match catalog {
        Ok(out) => (out.models, out.newly_entered_key),
        Err(local_ui::ConnectCatalogError::Fatal(e)) => return Err(e),
        Err(local_ui::ConnectCatalogError::Unreachable(_)) => {
            crate::screen::notice("Каталог недоступен. Проверьте адрес или введите ID вручную.");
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
    let id = match purpose {
        Purpose::Vision => pick_model(&models, &profile.model, rich)?,
        Purpose::Main => crate::ui::pick_model(&models, &profile, rich, || {
            crate::model_route::ensure_route_free_of_secrets(
                store,
                &profile,
                &events.secret_snapshot(),
            )
            .is_ok()
        })?,
    };
    let Some(id) = id else {
        return Ok(None);
    };
    let changed = moved || profile.model != id;
    profile.model = id;
    if (old.is_none() || moved) && new_key.is_none() {
        profile.local.as_mut().unwrap().runtime = match port {
            11434 => LocalRuntime::Ollama,
            1234 => LocalRuntime::LmStudio,
            _ => models
                .iter()
                .find(|m| m.id == profile.model)
                .and_then(|m| m.local_runtime)
                .unwrap_or(profile.local.as_ref().unwrap().runtime),
        };
    }
    crate::model_route::ensure_route_free_of_secrets(store, &profile, &events.secret_snapshot())?;
    profile.validate()?;
    let key = new_key.as_ref().or(initial_key).map(String::as_str);
    let usage = match purpose {
        Purpose::Vision => "Для чтения изображений",
        Purpose::Main
            if settings.vision.provider.as_deref() == Some("local")
                && settings.vision.model.as_deref() == Some(&name) =>
        {
            "Основная модель · этот профиль также читает изображения"
        }
        Purpose::Main => "Основная модель",
    };
    if !confirm(
        &mut profile,
        &models,
        key,
        changed,
        usage,
        moved && old_key.is_some(),
        rich,
    )
    .await?
    {
        return Ok(None);
    }
    let write = LocalProfileWrite::Edit {
        select_for_vision: purpose == Purpose::Vision,
        expected: old,
        expected_key: old_key.as_deref(),
        selection: &settings.vision,
    };
    *settings = store
        .save_local_profile(&name, write, profile, new_key.as_deref(), || {
            events.secret_snapshot()
        })?
        .0;
    Ok(Some(settings.local.profiles[&name].clone()))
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
    usage: &str,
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
                    format!("{usage} · Ключ прежнего адреса будет удалён")
                } else {
                    usage.to_owned()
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
                        crate::screen::notice("Укажите контекст от 2048 до 1048576 токенов");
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
                        crate::screen::notice(format!(
                            "Укажите лимит ответа от 1 до {cap} токенов"
                        ));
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
                LocalProfileWrite::Edit {
                    select_for_vision: true,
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
