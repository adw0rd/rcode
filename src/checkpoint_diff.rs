use std::path::PathBuf;

pub(crate) struct FileDiff {
    pub(crate) path: PathBuf,
    pub(crate) text: String,
}

#[derive(Default)]
pub(crate) struct CheckpointDiff {
    pub(crate) files: Vec<FileDiff>,
    pub(crate) notes: String,
    bytes: usize,
}

impl CheckpointDiff {
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    pub(crate) fn push_file(&mut self, path: PathBuf, text: String) {
        if !text.is_empty() {
            self.bytes += text.len();
            self.files.push(FileDiff { path, text });
        }
    }

    pub(crate) fn into_text(self) -> String {
        let mut text = String::new();
        if self.files.is_empty() {
            text.push_str("Нет отслеживаемых файловых изменений.\n");
        }
        for file in self.files {
            text.push_str(&file.text);
        }
        text.push_str(&self.notes);
        text
    }
}
