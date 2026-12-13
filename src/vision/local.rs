//! Выбор профиля чтения без переключения основного провайдера.
use crate::{
    app::Events,
    config::{ConfigStore, ProviderKind, ProviderSettings, Settings},
    interactive::choose,
    local_app,
    local_ui::editor::{Purpose, choice, edit, profiles},
};
use anyhow::{Result, bail};

pub(super) enum Selection {
    Existing(Box<ProviderSettings>),
    Saved(String),
}

pub(super) async fn pick(
    rich: bool,
    store: &ConfigStore,
    settings: &mut Settings,
    primary: &ProviderSettings,
    events: &Events,
) -> Result<Option<Selection>> {
    let mut entries = profiles(settings, store, events, Purpose::Vision);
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
    Ok(edit(rich, store, settings, old, events, Purpose::Vision)
        .await?
        .map(|profile| Selection::Saved(local_app::profile_name(&profile).to_owned())))
}
